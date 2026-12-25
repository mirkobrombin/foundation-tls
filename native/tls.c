/* One side of a TLS connection, done with OpenSSL. It never touches a socket:
 * what comes from the network is handed in, and what must be sent is fetched.
 *
 * All calls take a handle that `tls_open` returned. A session must not be used
 * by two threads at once. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "foundation/library.h"

#define TLS_FAILED (-1)
#define TLS_REASON 256

enum {
    TLS_RECEIVE = 1,
    TLS_SEND = 2,
    TLS_CLOSE = 3
};

enum {
    TLS_OUTPUT = 1,
    TLS_INPUT = 2,
    TLS_ERROR = 3,
    TLS_PROTOCOL = 4,
    TLS_VERSION_NAME = 5,
    TLS_CERTIFICATE = 6,
    TLS_CIPHER = 7
};

typedef struct {
    const uint8_t *data;
    size_t size;
} tls_text;

typedef struct {
    SSL_CTX *context;
    SSL *ssl;
    /* What came from the network, and what goes to it. Both belong to `ssl`. */
    BIO *from;
    BIO *to;
    /* What was decrypted and not fetched yet. */
    BIO *plain;
    /* The protocols a server knows, as they stand in the handshake. */
    uint8_t *protocols;
    size_t protocols_size;
    int closed;
    char reason[TLS_REASON];
} tls_session;

uint8_t *tls_buffer(uint64_t size) {
    return calloc(1, size > 0 ? (size_t)size : 1);
}

void tls_release(uint8_t *buffer, uint64_t size) {
    if (buffer != NULL)
        OPENSSL_cleanse(buffer, (size_t)size);
    free(buffer);
}

void tls_free(uintptr_t handle) {
    tls_session *session = (tls_session *)handle;
    if (session == NULL)
        return;
    SSL_free(session->ssl);
    SSL_CTX_free(session->context);
    BIO_free(session->plain);
    free(session->protocols);
    free(session);
}

static void tls_blame(tls_session *session, const char *otherwise) {
    unsigned long code = ERR_peek_last_error();
    long check = session->ssl != NULL ? SSL_get_verify_result(session->ssl) : X509_V_OK;
    const char *reason = NULL;
    if (check != X509_V_OK)
        reason = X509_verify_cert_error_string(check);
    else if (code != 0)
        reason = ERR_reason_error_string(code);
    if (reason == NULL)
        reason = otherwise;
    strncpy(session->reason, reason, TLS_REASON - 1);
    ERR_clear_error();
}

/* Reads the next text of the settings: four bytes of size, lowest first, and
 * the text. */
static int tls_next(const uint8_t **at, size_t *left, tls_text *text) {
    size_t size;
    if (*left < 4)
        return 0;
    size = (size_t)(*at)[0] | (size_t)(*at)[1] << 8 | (size_t)(*at)[2] << 16 |
           (size_t)(*at)[3] << 24;
    *at += 4;
    *left -= 4;
    if (size > *left || size > INT32_MAX)
        return 0;
    text->data = *at;
    text->size = size;
    *at += size;
    *left -= size;
    return 1;
}

/* Trusts all certificates of a PEM text. */
static int tls_trust(SSL_CTX *context, tls_text roots) {
    X509_STORE *store = SSL_CTX_get_cert_store(context);
    BIO *source;
    X509 *one;
    int count = 0;
    if (roots.size == 0)
        return SSL_CTX_set_default_verify_paths(context) == 1;
    source = BIO_new_mem_buf(roots.data, (int)roots.size);
    if (source == NULL)
        return 0;
    while ((one = PEM_read_bio_X509(source, NULL, NULL, NULL)) != NULL) {
        if (X509_STORE_add_cert(store, one) == 1)
            count += 1;
        X509_free(one);
    }
    BIO_free(source);
    ERR_clear_error();
    return count > 0;
}

/* Never asks for a password: a locked key is refused. */
static int tls_no_password(char *buffer, int size, int writing, void *data) {
    (void)buffer;
    (void)size;
    (void)writing;
    (void)data;
    return -1;
}

static int tls_identify(SSL_CTX *context, tls_text chain, tls_text key) {
    BIO *source;
    X509 *one;
    EVP_PKEY *secret;
    int result = 0;
    if (chain.size == 0 && key.size == 0)
        return 1;
    source = BIO_new_mem_buf(chain.data, (int)chain.size);
    if (source == NULL)
        return 0;
    one = PEM_read_bio_X509(source, NULL, NULL, NULL);
    if (one != NULL)
        result = SSL_CTX_use_certificate(context, one) == 1;
    X509_free(one);
    while (result && (one = PEM_read_bio_X509(source, NULL, NULL, NULL)) != NULL) {
        /* The context owns the certificate when it was added. */
        if (SSL_CTX_add_extra_chain_cert(context, one) != 1) {
            X509_free(one);
            result = 0;
        }
    }
    BIO_free(source);
    if (!result)
        return 0;
    ERR_clear_error();
    source = BIO_new_mem_buf(key.data, (int)key.size);
    if (source == NULL)
        return 0;
    secret = PEM_read_bio_PrivateKey(source, NULL, tls_no_password, NULL);
    BIO_free(source);
    result = secret != NULL && SSL_CTX_use_PrivateKey(context, secret) == 1 &&
             SSL_CTX_check_private_key(context) == 1;
    EVP_PKEY_free(secret);
    return result;
}

/* Chooses the first protocol of the server that the client knows too. */
static int tls_choose(SSL *ssl, const unsigned char **out, unsigned char *out_size,
                      const unsigned char *offered, unsigned int offered_size, void *data) {
    tls_session *session = data;
    unsigned char *chosen = NULL;
    int found = SSL_select_next_proto(&chosen, out_size, session->protocols,
                                      (unsigned int)session->protocols_size, offered,
                                      offered_size);
    (void)ssl;
    if (found != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = chosen;
    return SSL_TLSEXT_ERR_OK;
}

/* Tells who the server must be. */
static int tls_expect(SSL *ssl, tls_text name, int unchecked) {
    X509_VERIFY_PARAM *checks = SSL_get0_param(ssl);
    char text[256];
    int is_address;
    if (name.size == 0)
        return unchecked;
    if (name.size >= sizeof(text) || memchr(name.data, 0, name.size) != NULL)
        return 0;
    memcpy(text, name.data, name.size);
    text[name.size] = 0;
    is_address = X509_VERIFY_PARAM_set1_ip_asc(checks, text) == 1;
    ERR_clear_error();
    if (is_address)
        return 1;
    X509_VERIFY_PARAM_set_hostflags(checks, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    return X509_VERIFY_PARAM_set1_host(checks, text, 0) == 1 &&
           SSL_set_tlsext_host_name(ssl, text) == 1;
}

static int tls_prepare(tls_session *session, int server, int unchecked, const tls_text *texts) {
    int mode = SSL_VERIFY_NONE;
    int has_identity = texts[3].size > 0;
    if (session->context == NULL || session->plain == NULL)
        return 0;
    BIO_set_mem_eof_return(session->plain, -1);
    if (SSL_CTX_set_min_proto_version(session->context, TLS1_2_VERSION) != 1)
        return 0;
    if (server && !has_identity)
        return 0;
    if ((!server && !unchecked) || (server && texts[2].size > 0)) {
        mode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        if (!tls_trust(session->context, texts[2]))
            return 0;
    }
    SSL_CTX_set_verify(session->context, mode, NULL);
    if (!tls_identify(session->context, texts[3], texts[4]))
        return 0;
    if (server && texts[1].size > 0) {
        session->protocols = malloc(texts[1].size);
        if (session->protocols == NULL)
            return 0;
        memcpy(session->protocols, texts[1].data, texts[1].size);
        session->protocols_size = texts[1].size;
        SSL_CTX_set_alpn_select_cb(session->context, tls_choose, session);
    }
    session->ssl = SSL_new(session->context);
    session->from = BIO_new(BIO_s_mem());
    session->to = BIO_new(BIO_s_mem());
    if (session->ssl == NULL || session->from == NULL || session->to == NULL) {
        BIO_free(session->from);
        BIO_free(session->to);
        return 0;
    }
    BIO_set_mem_eof_return(session->from, -1);
    BIO_set_mem_eof_return(session->to, -1);
    SSL_set_bio(session->ssl, session->from, session->to);
    if (server) {
        SSL_set_accept_state(session->ssl);
        return 1;
    }
    SSL_set_connect_state(session->ssl);
    if (texts[1].size > 0 &&
        SSL_set_alpn_protos(session->ssl, texts[1].data, (unsigned int)texts[1].size) != 0)
        return 0;
    return tls_expect(session->ssl, texts[0], unchecked);
}

/* Goes on with the handshake and decrypts all there is. */
static int tls_drive(tls_session *session) {
    uint8_t block[16384];
    int count;
    int state;
    ERR_clear_error();
    if (!SSL_is_init_finished(session->ssl)) {
        count = SSL_do_handshake(session->ssl);
        if (count != 1) {
            state = SSL_get_error(session->ssl, count);
            if (state == SSL_ERROR_WANT_READ || state == SSL_ERROR_WANT_WRITE)
                return 0;
            tls_blame(session, "the handshake failed");
            return TLS_FAILED;
        }
    }
    for (;;) {
        count = SSL_read(session->ssl, block, sizeof(block));
        if (count <= 0)
            break;
        if (BIO_write(session->plain, block, count) != count) {
            tls_blame(session, "there is no memory");
            return TLS_FAILED;
        }
    }
    OPENSSL_cleanse(block, sizeof(block));
    state = SSL_get_error(session->ssl, count);
    if (state == SSL_ERROR_ZERO_RETURN) {
        session->closed = 1;
        return 0;
    }
    if (state == SSL_ERROR_WANT_READ || state == SSL_ERROR_WANT_WRITE)
        return 0;
    tls_blame(session, "the connection is damaged");
    return TLS_FAILED;
}

/* Starts a session. The settings are five texts: the name of the server, the
 * protocols, the trusted certificates, the own ones, and the own key. When a
 * setting is wrong the reason stands in the session, which `tls_state` shows. */
uintptr_t tls_open(uint32_t server, uint32_t unchecked, const uint8_t *settings, uint64_t size) {
    tls_session *session = calloc(1, sizeof(*session));
    tls_text texts[5];
    size_t left = (size_t)size;
    int index;
    int ok = 1;
    if (session == NULL)
        return 0;
    for (index = 0; index < 5 && ok; index++)
        ok = tls_next(&settings, &left, &texts[index]);
    ERR_clear_error();
    session->context = SSL_CTX_new(TLS_method());
    session->plain = BIO_new(BIO_s_mem());
    if (!ok || !tls_prepare(session, (int)server, (int)unchecked, texts))
        tls_blame(session, "the settings are not usable");
    else if (!server)
        tls_drive(session);
    return (uintptr_t)session;
}

/* Tells how a session stands: 1 when the handshake is done, 2 when the other
 * side has ended the connection, and 4 when it failed. */
uint32_t tls_state(uintptr_t handle) {
    const tls_session *session = (const tls_session *)handle;
    uint32_t state = 0;
    if (session->reason[0] != 0)
        return 4;
    if (SSL_is_init_finished(session->ssl))
        state |= 1;
    if (session->closed)
        state |= 2;
    return state;
}

int32_t tls_run(uintptr_t handle, uint32_t operation, const uint8_t *data, uint64_t size) {
    tls_session *session = (tls_session *)handle;
    size_t done = 0;
    if (session->reason[0] != 0)
        return TLS_FAILED;
    ERR_clear_error();
    switch (operation) {
    case TLS_RECEIVE:
        while (done < size) {
            int part = size - done > 1 << 20 ? 1 << 20 : (int)(size - done);
            if (BIO_write(session->from, data + done, part) != part) {
                tls_blame(session, "there is no memory");
                return TLS_FAILED;
            }
            done += (size_t)part;
        }
        return tls_drive(session);
    case TLS_SEND:
        while (done < size) {
            int part = size - done > 1 << 20 ? 1 << 20 : (int)(size - done);
            int sent = SSL_write(session->ssl, data + done, part);
            if (sent <= 0) {
                tls_blame(session, "the connection cannot send");
                return TLS_FAILED;
            }
            done += (size_t)sent;
        }
        return 0;
    case TLS_CLOSE:
        SSL_shutdown(session->ssl);
        ERR_clear_error();
        return 0;
    default:
        return TLS_FAILED;
    }
}

static int64_t tls_copy(const void *from, size_t size, uint8_t *out, uint64_t room) {
    if (size <= room && size > 0)
        memcpy(out, from, size);
    return (int64_t)size;
}

static int64_t tls_drain(BIO *from, uint8_t *out, uint64_t room) {
    size_t size = BIO_ctrl_pending(from);
    if (size > room || size > INT32_MAX || size == 0)
        return (int64_t)(size > INT32_MAX ? INT32_MAX : size);
    return BIO_read(from, out, (int)size);
}

static int64_t tls_certificate(const tls_session *session, uint8_t *out, uint64_t room) {
    X509 *one = SSL_get0_peer_certificate(session->ssl);
    int size;
    if (one == NULL)
        return 0;
    size = i2d_X509(one, NULL);
    if (size > 0 && (uint64_t)size <= room)
        size = i2d_X509(one, &out);
    return size;
}

/* Writes a part of the session into a buffer and returns its size. When that
 * is more than the room nothing was written. */
int64_t tls_fetch(uintptr_t handle, uint32_t what, uint8_t *out, uint64_t room) {
    tls_session *session = (tls_session *)handle;
    const unsigned char *protocol = NULL;
    unsigned int size = 0;
    const char *text;
    if (what == TLS_ERROR)
        return tls_copy(session->reason, strlen(session->reason), out, room);
    if (session->ssl == NULL)
        return 0;
    switch (what) {
    case TLS_OUTPUT:
        return tls_drain(session->to, out, room);
    case TLS_INPUT:
        return tls_drain(session->plain, out, room);
    case TLS_PROTOCOL:
        SSL_get0_alpn_selected(session->ssl, &protocol, &size);
        return tls_copy(protocol, size, out, room);
    case TLS_VERSION_NAME:
        text = SSL_get_version(session->ssl);
        return tls_copy(text, strlen(text), out, room);
    case TLS_CERTIFICATE:
        return tls_certificate(session, out, room);
    case TLS_CIPHER:
        text = SSL_get_cipher_name(session->ssl);
        return tls_copy(text, strlen(text), out, room);
    default:
        return 0;
    }
}

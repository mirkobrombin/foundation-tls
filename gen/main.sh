#!/bin/sh
# Writes the certificates in testdata. Call it in the root of the package.
set -e
cd testdata
days="-days 36500"

authority() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes $days \
        -keyout "$1.key" -out "$1.pem" -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
}

# Makes a certificate: the name of the files, the authority, the subject, the
# names, and how long it is good.
signed() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$1.key" -out "$1.csr" -subj "/CN=$3"
    printf '%s\nbasicConstraints=critical,CA:FALSE\n' "$4" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -out "$1.pem" -extfile "$1.ext" $5
    rm "$1.csr" "$1.ext"
}

authority root "Test Root"
authority other "Another Root"
signed server root "db.example" "subjectAltName=DNS:db.example,DNS:*.db.example,IP:127.0.0.1" "$days"
signed client root "anna" "subjectAltName=DNS:anna.example" "$days"
signed old root "db.example" "subjectAltName=DNS:db.example" "-days -1"
rm root.key other.key

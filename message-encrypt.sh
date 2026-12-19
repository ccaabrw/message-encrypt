#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -ne 4 || ( $1 != encrypt && $1 != decrypt ) ]]; then
    echo "Usage: $0 encrypt|decrypt KEY INPUT OUTPUT" >&2
    exit 2
fi

command=$1
key=$2
input=$3
output=$4
if [[ -d $output ]]; then
    echo "Output must be a file, not a directory." >&2
    exit 1
fi
temp_dir=$(mktemp -d)
trap 'rm -rf -- "$temp_dir"' EXIT

if [[ $command == encrypt ]]; then
    if ! grep -q '^ssh-rsa ' "$key"; then
        echo "Encryption requires an RSA SSH public key." >&2
        exit 1
    fi
    ssh-keygen -e -m PKCS8 -f "$key" > "$temp_dir/public.pem"
    openssl ecparam -name prime256v1 -genkey -noout -out "$temp_dir/signer.pem"
    openssl x509 -new -force_pubkey "$temp_dir/public.pem" -key "$temp_dir/signer.pem" \
        -subj /CN=message-encrypt -days 1 -out "$temp_dir/cert.pem"
    openssl cms -encrypt -binary -aes-256-gcm -outform DER -in "$input" \
        -out "$temp_dir/result" -recip "$temp_dir/cert.pem" \
        -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256
else
    cp -- "$key" "$temp_dir/private"
    chmod 600 "$temp_dir/private"
    ssh-keygen -q -p -m PEM -N '' -f "$temp_dir/private" >&2
    openssl cms -decrypt -binary -inform DER -in "$input" \
        -out "$temp_dir/result" -inkey "$temp_dir/private"
    chmod 600 "$temp_dir/result"
    if [[ -e $output ]]; then
        chmod 600 "$output"
    fi
fi

cp -- "$temp_dir/result" "$output"

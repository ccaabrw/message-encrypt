#!/usr/bin/env bash

# Encrypt or decrypt a file using OpenSSL CMS.  The public-key side expects an
# RSA SSH public key; the private-key side expects the matching SSH private key.
# This script deliberately leaves the caller's key files untouched.

# Fail immediately on an unhandled command error, use strict variable checking,
# and make pipeline failures count as errors.  Bash's PIPESTATUS is not used
# here, but pipefail also keeps future pipeline additions from hiding failures.
set -euo pipefail

# Restrict files created by this process to the current user.  This protects
# temporary key material and intermediate results on Unix-like systems.
umask 077

# Validate both the operation and its argument count before touching any files.
# Exit 2 distinguishes command-line usage errors from operational failures.
if [[ $# -ne 4 || ( $1 != encrypt && $1 != decrypt ) ]]; then
    echo "Usage: $0 encrypt|decrypt KEY INPUT OUTPUT" >&2
    exit 2
fi

# Separate positional arguments into descriptive names for the rest of the script.
command=$1
key=$2
input=$3
output=$4

# Creating a regular file with the path of an existing directory would otherwise
# fail later or be misleading; reject that case as an explicit user error.
if [[ -d $output ]]; then
    echo "Output must be a file, not a directory." >&2
    exit 1
fi

# Work in a private temporary directory so intermediate keys, certificates, and
# plaintext never become predictable final files.  mktemp creates a unique dir.
temp_dir=$(mktemp -d)

# Always remove the temporary directory on exit when the shell is still running.
# Signals can terminate the shell before this trap, so use a trusted machine and
# secure temporary storage; a temporary copy of private key material may remain.
trap 'rm -rf -- "$temp_dir"' EXIT

if [[ $command == encrypt ]]; then
    # CMS encryption needs an RSA public key.  SSH RSA keys are ASCII text that
    # start with this marker, while other SSH key formats are explicitly rejected.
    if ! grep -q '^ssh-rsa ' "$key"; then
        echo "Encryption requires an RSA SSH public key." >&2
        exit 1
    fi

    # Convert the SSH public key to PKCS#8 PEM for OpenSSL.  CMS requires an
    # X.509 certificate, so the converted key is used to wrap a temporary signer.
    ssh-keygen -e -m PKCS8 -f "$key" > "$temp_dir/public.pem"

    # The temporary ECDSA key exists only to issue the short-lived self-signed
    # certificate.  It is not the recipient key and is not retained after exit.
    openssl ecparam -name prime256v1 -genkey -noout -out "$temp_dir/signer.pem"

    # Replace the self-signing request's public key with the RSA recipient key.
    # The certificate authenticates the key identity within CMS, not the sender.
    # Its one-day lifetime is sufficient because it is only a local wrapper.
    openssl x509 -new -force_pubkey "$temp_dir/public.pem" -key "$temp_dir/signer.pem" \
        -subj /CN=message-encrypt -days 1 -out "$temp_dir/cert.pem"

    # Encrypt the complete input in binary DER format.  AES-256-GCM provides
    # confidentiality and integrity, while RSA-OAEP/SHA-256 protects the session
    # key; RSA OAEP padding avoids the unsafe PKCS#1 v1.5 padding default.
    openssl cms -encrypt -binary -aes-256-gcm -outform DER -in "$input" \
        -out "$temp_dir/result" -recip "$temp_dir/cert.pem" \
        -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256
else
    # Copy rather than edit the private key.  ssh-keygen will create a PEM copy
    # in place in the temporary directory, preserving the caller's original file.
    cp -- "$key" "$temp_dir/private"
    chmod 600 "$temp_dir/private"

    # Convert an OpenSSH-format private key to PEM and keep it unencrypted in the
    # private temporary directory.  If the source has a passphrase, ssh-keygen
    # prompts for it; -N '' supplies no passphrase for the converted copy.
    ssh-keygen -q -p -m PEM -N '' -f "$temp_dir/private" >&2

    # Decrypt and authenticate the CMS envelope.  OpenSSL returns a failure for
    # wrong keys or modified ciphertext, and strict mode prevents continuing past
    # that failure.
    openssl cms -decrypt -binary -inform DER -in "$input" \
        -out "$temp_dir/result" -inkey "$temp_dir/private"

    # Restrict the temporary plaintext and any pre-existing destination file
    # before publishing it.  For a new file, umask 077 already restricts creation.
    chmod 600 "$temp_dir/result"
    if [[ -e $output ]]; then
        chmod 600 "$output"
    fi
fi

# Publish only after encryption or authenticated decryption has completed in the
# temporary result.  Existing output files are overwritten only after success.
cp -- "$temp_dir/result" "$output"

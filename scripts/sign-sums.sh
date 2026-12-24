#!/bin/sh
# Signs dist/SHA256SUMS with the Ed25519 release key in $HEADROOM_SIGNING_KEY
# (PEM), writes dist/SHA256SUMS.sig (raw 64-byte signature) and verifies it
# with the public key derived from the same key. The key only ever exists
# in a 0600 temporary file that is removed on exit.
set -eu
: "${HEADROOM_SIGNING_KEY:?HEADROOM_SIGNING_KEY is not set: refusing to publish an unsigned release}"
dir=${1:-dist}
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$HEADROOM_SIGNING_KEY" > "$tmp/key.pem"
openssl pkey -in "$tmp/key.pem" -pubout -out "$tmp/pub.pem"
openssl pkeyutl -sign -rawin -inkey "$tmp/key.pem" -in "$dir/SHA256SUMS" -out "$dir/SHA256SUMS.sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$tmp/pub.pem" -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig"
test "$(wc -c < "$dir/SHA256SUMS.sig")" -eq 64
pub=$(openssl pkey -in "$tmp/pub.pem" -pubin -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
echo "public key (hex): $pub"
# The key must be the one compiled into headroom, or no installed binary
# could verify this release. HEADROOM_EXPECTED_PUBKEY overrides it for tests.
src=$(dirname "$0")/../src/cli/update.rs
expected=${HEADROOM_EXPECTED_PUBKEY:-$(sed -n 's/^\/\/\/ Ed25519 public key that signs `SHA256SUMS` (hex: \([0-9a-f]\{64\}\)).*/\1/p' "$src")}
if [ "$pub" != "$expected" ]; then
    echo "sign-sums: signing key does not match the public key in src/cli/update.rs ($expected)" >&2
    exit 1
fi

#!/bin/sh
# Creates the Secrets the relay and the KestreLynx Pod share: a private CA
# and a certificate it signs for the relay, and the token the relay accepts.
#
#   kestrelynx-runtime/kestrelynx-relay-tls     tls.crt, tls.key
#   kestrelynx-runtime/kestrelynx-relay-token   token
#   kestrelynx/kestrelynx-relay-client          ca.crt, token
#
# The CA's key is not kept: a new certificate means running this again, which
# replaces all three. Needs openssl and kubectl; both namespaces must exist.
set -eu

RUNTIME_NS=${RUNTIME_NS:-kestrelynx-runtime}
MAIN_NS=${MAIN_NS:-kestrelynx}
SERVER_NAME=${SERVER_NAME:-kestrelynx-relay}
DAYS=${DAYS:-825}

umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "$dir/ca.key"
openssl req -x509 -new -key "$dir/ca.key" -sha256 -days "$DAYS" -subj "/CN=kestrelynx-relay-ca" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign" -out "$dir/ca.crt"
openssl ecparam -name prime256v1 -genkey -noout -out "$dir/tls.key"
openssl req -new -key "$dir/tls.key" -subj "/CN=$SERVER_NAME" -out "$dir/tls.csr"
printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$SERVER_NAME" > "$dir/ext"
openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -sha256 -days "$DAYS" \
  -extfile "$dir/ext" -out "$dir/tls.crt" 2>/dev/null
openssl rand -hex 32 > "$dir/token"

apply() { kubectl create "$@" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; }
apply secret tls kestrelynx-relay-tls -n "$RUNTIME_NS" --cert="$dir/tls.crt" --key="$dir/tls.key"
apply secret generic kestrelynx-relay-token -n "$RUNTIME_NS" --from-file=token="$dir/token"
apply secret generic kestrelynx-relay-client -n "$MAIN_NS" --from-file=ca.crt="$dir/ca.crt" --from-file=token="$dir/token"
echo "created kestrelynx-relay-tls and kestrelynx-relay-token in $RUNTIME_NS, kestrelynx-relay-client in $MAIN_NS"

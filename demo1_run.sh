#!/bin/bash
# Demo clip 1: orchestrator finding real PQ-mismatched crypto on a lab server.
set -e
cd "$(dirname "$0")"
export PS1='$ '
export PYTHONDONTWRITEBYTECODE=1

tmp=$(mktemp -d)
cleanup() { kill $SRV_PID 2>/dev/null; rm -rf "$tmp"; }
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
  -days 1 -nodes -subj "/CN=app.internal.lab" 2>/dev/null

clear
echo '$ # spin up a lab TLS endpoint: hybrid post-quantum key exchange, classical RSA cert'
sleep 1.4
openssl s_server -accept 8443 -cert "$tmp/cert.pem" -key "$tmp/key.pem" \
  -tls1_3 -groups X25519MLKEM768:X25519 -www -quiet &
SRV_PID=$!
sleep 1
echo
sleep 0.6
echo '$ ./orchestrator.py 127.0.0.1'
sleep 1.2
python3 orchestrator.py 127.0.0.1
sleep 2.5

#!/bin/bash
# Demo clip 3: the full enterprise-scale run -- network (DMZ edge gateway,
# internal LB, orders DB, legacy mainframe bridge, message broker, two SSH
# bastions), filesystem (web/app/k8s/backup cert stores), application code
# (five repos across four languages), and a real HashiCorp Vault instance
# (Transit keys, the internal root CA, and a leaked KV secret) in one pass.
#
# Assumes lab/enterprise_network.py and the pqc-vault-enterprise container
# are already running (see README.md) -- this just drives orchestrator.py
# against the live targets, nothing here is mocked.
set -e
cd "$(dirname "$0")"
export PS1='$ '
export PYTHONDONTWRITEBYTECODE=1
export VAULT_TOKEN=pqc-demo-root

clear
echo '$ # one pass: edge/internal/db/legacy/broker tiers, two bastions,'
echo '$ # filesystem cert stores, five code repos, and a real Vault instance'
sleep 2
echo '$ ./orchestrator.py 127.0.0.1 \'
echo '    tls:127.0.0.1:54023 tls:127.0.0.1:42535 tls:127.0.0.1:45129 tls:127.0.0.1:59169 \'
echo '    ssh:127.0.0.1:40169 ssh:127.0.0.1:35563 \'
echo '    fs:lab/filesystem code:lab/codebase vault:http://127.0.0.1:8200'
sleep 1.5
./orchestrator.py 127.0.0.1 \
  tls:127.0.0.1:54023 tls:127.0.0.1:42535 tls:127.0.0.1:45129 tls:127.0.0.1:59169 \
  ssh:127.0.0.1:40169 ssh:127.0.0.1:35563 \
  "fs:$(pwd)/lab/filesystem" "code:$(pwd)/lab/codebase" "vault:http://127.0.0.1:8200" \
  --out out/cbom-enterprise-demo.json
sleep 3

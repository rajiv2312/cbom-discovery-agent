# crypto-discovery-agent

A planner/worker discovery harness, in the shape of a planner/worker
agentic security architecture (planner decomposes a target into tasks,
worker agents execute and report back, planner replans), scoped to
**crypto/CBOM discovery only** -- there is no exploitation task type.

Goal: prove a unified agent architecture can discover cryptography in use
across a target -- network services (active and passive), the filesystem
(local and remote), application source code and its dependency manifests,
and a key vault -- and feed every one of those surfaces into a **single,
standards-compliant [CycloneDX](https://cyclonedx.org/) Cryptography Bill of
Materials (CBOM)**, not a proprietary format.

**Status**: a rough first open-source cut, not a finished product. Every
surface listed below is real working code against real tools and fixtures
(98/98 tests passing, nothing mocked) -- but "works" and "production-grade"
aren't the same claim. This is published so other people can take it
further, not because it's done. See "Extending this" below for the seams
it was deliberately built around, and "Known gaps" for what it doesn't do
yet, including a few things that need real infrastructure this project
never had access to.

## Why CycloneDX

[CycloneDX](https://cyclonedx.org/) is the OWASP-stewarded, ECMA-standardized
BOM format; its [1.6 specification](https://cyclonedx.org/docs/1.6/json/)
introduced the `cryptographic-asset` component type specifically for
CBOMs -- the four `assetType`s (`algorithm`, `certificate`,
`related-crypto-material`, `protocol`) and their properties
(`algorithmProperties`, `certificateProperties`,
`relatedCryptoMaterialProperties`, `protocolProperties`) are the actual
spec fields, not a custom schema this project invented. Every finding from
every surface below -- a weak TLS cipher, a cert on disk, a Java keystore
entry, an outdated library pin -- is emitted as one of those four asset
types into one `bomFormat: "CycloneDX"`, `specVersion: "1.6"` document, so
the output drops straight into any CycloneDX-consuming tool (dependency-
track, a CI gate, another team's SBOM pipeline) without a translation step.
Project-specific detail that doesn't have a spec field yet (a priority
verdict, the reason for it, which clients/server-names were seen) is
carried as CycloneDX's own `properties` extension points
(`pqwatch:priority`, `pqwatch:reason`, ...), never by inventing new
top-level fields the spec doesn't define.

## Discovery surfaces

Target shapes, dispatched by prefix (bare host = network, everything else is
a leaf scan with no port-discovery step first):

| Target                              | Task                        | What it does |
|--------------------------------------|------------------------------|---------------|
| `10.0.0.5`                          | `discover` -> fan-out        | nmap top-100 port scan, fans out into TLS/SSH fingerprinting |
| `tls:<host:port>`                    | `fingerprint_tls`            | direct TLS fingerprint, skipping port discovery |
| `ssh:<host:port>`                    | `fingerprint_ssh`            | direct SSH fingerprint, same rationale as `tls:` |
| `starttls:<proto>:<host:port>`       | `fingerprint_starttls`       | opportunistic-TLS fingerprint (smtp/imap/pop3/ftp/ldap/xmpp); also catches a service speaking plaintext with no STARTTLS offered at all -- a finding in its own right, not a silent miss |
| `pcap:<file>[,<file>...]`            | `scan_pcap`                  | passive discovery from a capture file, via `pqwatch/cbom.py`'s existing `read_tls`/`read_ssh` parser -- no active probe at all, the only option on a segment active probing isn't permitted on |
| `fs:/path`                          | `scan_filesystem_certs`      | walks a directory for PEM certs (including multi-cert chain bundles, each tier assessed independently), private keys, SSH host keys, and Java keystores (`.jks`/`.p12`/`.pfx`, tried against common default passwords) |
| `sshfs:<user@host>:<port>:/path`     | `scan_remote_filesystem`     | the same filesystem scan, over a real SSH connection (key-based; `CRYPTOAGENT_SSH_KEY` env var for the identity file) -- the fleet-scale mechanism, demonstrated against one host rather than thousands |
| `code:/path`                        | `scan_code_crypto`           | Python files: AST-based call-site detection (resolves imports/aliases, so `from Crypto.Cipher import DES3; DES3.new(...)` is recognized, not just a literal string match). Every other language: regex scan, case-insensitive. Also finds private keys embedded directly in source, cert/key path references cross-checked against the filesystem scan, and JWT/token signing-algorithm usage (`alg: none` bypass, RS/ES/PS* asymmetric, HS* symmetric) |
| `manifests:/path`                   | `scan_dependency_manifests`  | parses `requirements.txt`/`package.json`/`pom.xml`/`go.mod` for crypto libraries pinned below a version with a real, cited reason (a disclosed CVE, or predating that library's PQC support) |
| `libs:<label>`                      | `scan_installed_crypto_libs` | what's actually installed on this host right now (OpenSSL CLI version, `libssl*` via dpkg) -- a supply-chain manifest says what's *declared*, this says what's *linked* |
| `vault:http://...`                  | `scan_vault`                 | auto-discovers Vault mounts; scans Transit keys, the PKI root CA, and KV secrets for leaked key material |

## Governance layer

Discovery only answers "what crypto is where." A real CBOM program needs
three more questions answered on top of that, each its own module so each
can be swapped for the real enterprise system it stands in for:

- **Whose is this, and does it matter?** `ownership.py` joins every finding
  to a system name and an owning team via `lab/asset_registry.json` --
  explicitly a stand-in for a live CMDB lookup; the join logic is written so
  swapping `load_registry()` for a CMDB API call is a one-function change.
  Network-tier matching keys off the certificate's Subject CN (stable across
  restarts), not the dialed IP:port (random in the lab) -- `aggregate.py`
  extracts the CN from `pqwatch/cbom.py`'s cert parsing for exactly this
  reason. SSH bastions have no certificate and therefore no stable
  identifier at all; they're left unmapped rather than guessed at, a real
  limitation, not an oversight.
- **Is this acceptable *today*, by our own standard?** `policy.py` checks
  findings against `lab/policy.json`, a fictional org crypto policy --
  deliberately a different, often stricter question than the SAFE/WEAK/
  UNKNOWN PQC classification. An RSA-2048 certificate is a routine WEAK
  (classical, not yet broken) in the PQC taxonomy and can still be a policy
  violation right now if the org's own standard calls for 3072-bit RSA.
  The fictional policy's own thresholds are sourced from real NIST
  guidance, not picked arbitrarily (see `policy.py`'s docstring and
  `lab/policy.json`'s `_references` for exact citations), including a
  distinct **advisory** dimension -- separate from `violations` -- for
  NIST IR 8547 (final, 2026-10-27), which deprecates RSA/ECDSA/EdDSA/
  classical Diffie-Hellman after 2030 *at every approved strength* and
  disallows them under NIST standards after 2035. A fully policy-compliant
  RSA-3072 or ECDSA-P256 cert still carries that advisory: nothing here is
  non-compliant today solely for being classical, but every classical
  finding is on a known clock regardless of how well-configured it is.
- **Is remediation landing?** `drift.py` diffs two runs' row exports
  (`out/cbom-rows.json`) and reports what's newly HIGH, what's resolved, and
  what's still outstanding -- the lifecycle question a single snapshot can't
  answer. `remediation.py` writes a markdown checklist of actionable
  findings grouped by owner (`out/cbom-remediation.md`) -- the honest
  stand-in for filing into a real ticketing system, which this environment
  has no API access to.

## Pieces

- `tasks.py` -- `Task`/`Finding` data model
- `planner.py` -- dispatches each target by prefix (see table above); for
  bare hosts, fans a `discover` result out into per-port
  `fingerprint_tls`/`fingerprint_ssh` tasks
- `worker.py` -- the network workers: `discover`, `fingerprint_tls`,
  `fingerprint_ssh`, `fingerprint_starttls`
- `workers_extra.py` -- every other worker: filesystem cert/key/keystore walk
  and its SSH-remote variant, static code crypto scan (AST for Python, regex
  elsewhere) with embedded-key/path-reference/JWT detection, dependency
  manifest scanning, installed-library inventory, passive pcap discovery,
  and Vault mount inventory
- `orchestrator.py` -- runs the plan/dispatch/replan loop locally; CLI entry;
  also loads the asset registry and org policy, writes the HTML report and
  remediation queue, and runs a drift diff if `--diff` is given
- `pqwatch/` -- vendored in full: a standalone active/passive TLS+SSH CBOM
  tool this project builds on rather than reimplements. Runs on its own
  (`pqwatch/cbom.py --help`); see `pqwatch/README.md`.
- `aggregate.py` -- Findings -> CycloneDX CBOM + the flat row list every
  other module (report, policy, ownership, drift, remediation) consumes.
  Network findings go through `pqwatch/cbom.py`'s `Inventory` (reused, not
  reimplemented); every other surface doesn't fit that endpoint-shaped model,
  so `build_extra_components` emits CycloneDX components directly, using the
  same SAFE/WEAK/UNKNOWN vocabulary so every surface lands in one consistent
  taxonomy
- `ownership.py`, `policy.py`, `drift.py`, `remediation.py` -- the governance
  layer described above
- `report.py` -- static, self-contained HTML report (System/Owner columns
  when a registry is supplied)
- `adapters.py` -- two unfilled integration seams for a larger agentic
  security platform: `NativeWorkerAdapter` (register as a worker, if its
  planner supports that) and `PipelineAdapter` (post-process its existing
  scan output, if it doesn't). Neither is wired to a real instance yet --
  fill in the transport once that deployment's interface is known.
- `test_agent_lab.py` -- loopback-only test lab for the network surfaces
  (including STARTTLS, passive pcap capture, and SSH-remote filesystem
  scanning against a real disposable SSH-server container), same pattern as
  `pqwatch/test_lab.py` and `test_cbom.py`: spin up real servers, run the
  real workers, check the aggregated CBOM priority matches what that
  configuration should produce.
- `test_extra_surfaces.py` -- same ethos for filesystem/code/vault/manifest/
  library surfaces: real fixtures under `lab/`, a real disposable HashiCorp
  Vault dev container for the vault surface, and a dedicated false-positive
  regression (`lab/codebase/app/comment_noise.py`) proving the AST scan
  doesn't flag a comment that merely names a weak algorithm.
- `test_governance.py` -- policy evaluation, drift diffing, and the
  remediation queue, against real rows from the real fixtures.
- `lab/filesystem/` -- certs/keys/keystores as before, plus
  `opt/app/certs-chain/fullchain.pem`: a real 3-tier chain (strong ECDSA
  root, deliberately weak RSA-1024/SHA-1 intermediate, fine-on-its-own ECDSA
  leaf), proving a weak link in the *middle* of an otherwise-fine chain is
  caught, not just the leaf.
- `lab/codebase/` -- as before, plus `api-gateway/jwt_auth.py` (an `alg:
  none` signature bypass, RS256 asymmetric, HS256 symmetric), manifest files
  with deliberately outdated crypto-library pins (`legacy/requirements.txt`,
  `legacy/pom.xml`, `mobile-sdk/package.json`, `payments-service/go.mod`),
  and `app/comment_noise.py` (the AST false-positive regression fixture).
- `lab/asset_registry.json`, `lab/policy.json` -- the governance-layer
  fixtures described above.
- `lab/starttls_stand_in.py` -- minimal real SMTP+STARTTLS socket stand-ins
  (one offers STARTTLS, one deliberately doesn't), same pattern as
  `pqwatch/test_cbom.py`'s `ssh_stand_in`.
- `lab/enterprise_network.py` -- stands up a 7-tier network topology on
  loopback and prints ready-to-use `orchestrator.py` targets;
  `demo3_enterprise.sh` drives a full run against it.

## Requirements

Python 3 with the standard library only (no `pip install`). The network and
remote-file workers call system tools that must be on `PATH`; they are not
bundled, so your own vetted, patched copies are used.

| Tool | Needed for | Without it |
|---|---|---|
| `nmap` | `host` discovery, SSH algorithm enumeration | no port discovery, so no fan-out into TLS/SSH fingerprinting |
| `openssl` | `tls:`, `starttls:` and discovered TLS ports | no TLS/STARTTLS findings |
| `ssh-keyscan` (OpenSSH client) | `ssh:` and discovered SSH ports | no SSH host keys |
| `ssh`, `scp` (OpenSSH client) | `sshfs:` remote filesystem scans | those targets fail |

Install on Debian/Ubuntu: `sudo apt install nmap openssl openssh-client`.
On macOS: `brew install nmap openssl openssh`.

The filesystem, code, manifest, Vault and pcap scans, and the aggregator and
governance layer, need none of these. At startup the orchestrator checks the
tools your targets need and prints a warning for each one that is missing,
instead of letting those scans fail quietly.

## Run it

```
./orchestrator.py 10.0.0.5 10.0.0.6                                  # network only
./orchestrator.py "fs:/etc/ssl" "code:/srv/app" "manifests:/srv/app" \
                   "libs:prod-host-1" "vault:http://127.0.0.1:8200" 10.0.0.5
./orchestrator.py "starttls:smtp:mail.corp.internal:25"              # opportunistic TLS
./orchestrator.py "pcap:capture.pcapng"                              # passive, no probe
./orchestrator.py "sshfs:svc@10.0.0.9:22:/etc/ssl"                   # remote filesystem
```

`VAULT_TOKEN` must be set in the environment for `vault:` targets;
`CRYPTOAGENT_SSH_KEY` for `sshfs:` targets.

Writes `out/cbom.json` (CycloneDX 1.6), `out/cbom-raw.json` (raw findings),
`out/cbom-rows.json` (the flat row list, for `--diff` against a later run),
`out/cbom-report.html` (static HTML, with System/Owner columns from
`--registry`), and `out/cbom-remediation.md` (grouped-by-owner checklist);
prints a priority-sorted summary, policy violations, and (with `--diff`) a
drift report to stderr.

`--registry lab/asset_registry.json` (default) and `--policy lab/policy.json`
(default) can be pointed at a real org's files; pass empty strings to
disable either.

## Try the full demo locally

```
./orchestrator.py "fs:$(pwd)/lab/filesystem" "code:$(pwd)/lab/codebase" \
                   "manifests:$(pwd)/lab/codebase" "libs:localhost" \
                   "vault:http://127.0.0.1:8200" 127.0.0.1
```

Needs a Vault dev container running first:

```
docker run -d --rm --name pqc-vault-demo -p 8200:8200 \
  -e VAULT_DEV_ROOT_TOKEN_ID=pqc-demo-root \
  -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
  hashicorp/vault:latest server -dev
export VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=pqc-demo-root
curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" $VAULT_ADDR/v1/sys/mounts/transit -d '{"type":"transit"}'
curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" $VAULT_ADDR/v1/transit/keys/payment-card-pan-encryption -d '{"type":"aes256-gcm96"}'
curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" $VAULT_ADDR/v1/transit/keys/legacy-document-signing -d '{"type":"rsa-2048"}'
curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" $VAULT_ADDR/v1/transit/keys/service-mesh-mtls -d '{"type":"ecdsa-p256"}'
```

## Test it

```
./test_agent_lab.py          # network surfaces: active, STARTTLS, passive pcap, SSH-remote
./test_extra_surfaces.py     # filesystem, code, manifests, libraries, vault
./test_governance.py         # ownership, policy (incl. NIST IR 8547 timeline advisories), drift, remediation queue
```

98 checks total across those three suites, all against real tools/fixtures/containers, none mocked.

```
./test_preflight.py          # startup tool check (7 checks; the one test that fakes PATH lookups, to simulate missing tools)
```

## Extending this

Every piece here was built as a plug-in point, not a one-off script, on the
assumption that someone else would want to add a surface, swap a stand-in
for a real system, or tighten a detection this round left loose. The
concrete seams, in roughly the order a new contributor would hit them:

- **Add a new discovery surface.** Write a function that takes a `Task` and
  returns a `Finding` (see any function in `workers_extra.py` for the
  shape), register it in `DISPATCH_EXTRA`, and add its target prefix to
  `planner.py`'s `LEAF_PREFIXES`. That's the whole contract -- the
  aggregator, the HTML report, the ownership/policy/drift layers all accept
  anything that emits the same 9-tuple row shape, with no changes needed on
  their end. A Kerberos or SNMP worker, or a cloud-KMS worker once someone
  has real credentials to test against, slots in exactly this way.
- **Add a detection rule.** Network/code patterns live in flat, readable
  tables -- `CODE_RULES` and `PYTHON_CALL_RULES` in `workers_extra.py`,
  `KNOWN_CRYPTO_LIBRARIES` for supply-chain versions. Adding a rule is
  adding a table row, not touching control flow.
- **Extend AST-based scanning past Python.** `_ast_scan_python` is the
  template: parse with the language's own AST/CST library, resolve import
  aliases, match on dotted call names. Go (`go/ast`), Java (anything that
  wraps `javaparser`), and JS/TS (`@babel/parser` or similar, called out as
  a subprocess if no clean Python binding exists) are the natural next
  three, in roughly that order of value given how much of this codebase's
  own `lab/codebase/` fixture set is Java and Go.
- **Replace a stand-in with the real system it's standing in for.**
  `ownership.py`'s `load_registry()` reads a static JSON file; replacing it
  with a real CMDB API call is a one-function change, not a rearchitecture
  -- `lookup()`/`annotate_rows()` don't care where the data came from.
  `remediation.py`'s `write_remediation_queue()` is the same shape for a
  real ticketing API (ServiceNow, Jira): same grouping-by-owner logic, swap
  the markdown write for a `POST`.
- **Tighten what's already there.** The regex code rules will false-positive
  on a comment or string literal in every language except Python (which has
  the AST treatment); the keystore default-password list is four entries;
  drift tracking keys off `(via, location)`, which breaks if a network
  target's port changes between runs without a stable certificate CN to
  fall back on. None of these are architectural -- they're exactly the kind
  of thing a second pass, by someone else, should find easy to improve.
- **Wire it into a real agent framework.** `adapters.py` has two unfilled
  integration seams (`NativeWorkerAdapter`, `PipelineAdapter`) written
  against a planner/worker architecture generically, not against any one
  product -- fill in the transport once you know what interface your
  own agentic security tooling actually exposes.

Issues and PRs welcome; the test suites (`test_agent_lab.py`,
`test_extra_surfaces.py`, `test_governance.py`) are the bar a change needs
to clear, and the same "nothing mocked, real tools against real fixtures"
ethos is the one thing worth preserving as this grows.

## Known gaps (v0)

Still real limitations, carried over or newly surfaced by this round of work:

- SSH worker needs `-sV` on the nmap call for `ssh2-enum-algos` to fire at
  all on a non-standard port -- fixed, but means every SSH fingerprint does
  a full service-detection probe first (slower).
- TLS <=1.2: the single `negotiated_group` derived from `openssl s_client`
  is applied to *every* cipher suite nmap enumerated as supported on that
  port, not just the one actually negotiated in that handshake.
- `discover()` uses nmap's top 100 ports; anything crypto-relevant outside
  that list is missed unless targeted directly as `host:port`.
- AST-based scanning only covers Python. Java/Go/JS/C/Ruby/PHP stay on the
  regex rules, which can still false-positive on a comment or string literal
  naming an algorithm, or miss usage that's aliased or constructed
  dynamically -- building an equivalent AST resolver for each of those
  languages' own syntax is real, separate work this round didn't attempt.
- Key-path references in code are cross-checked against the filesystem scan
  by basename only, within the same run.
- Keystore scanning only tries a short, well-known default-password list.
- Vault coverage spans Transit, PKI, and KV mounts over HTTP, read-only --
  no AWS KMS/Azure Key Vault/GCP KMS.
- STARTTLS support covers SMTP/IMAP/POP3/FTP/LDAP/XMPP/MySQL/Postgres
  protocol names as understood by `openssl s_client -starttls`; it does not
  cover protocols openssl itself has no STARTTLS mode for (Kerberos, SNMP,
  RDP) -- those would need protocol-specific clients this round didn't build.
- Passive pcap discovery sees the key-exchange group under TLS 1.3 but
  genuinely cannot see the certificate (encrypted in the handshake) without
  the session keys -- correctly reported as REVIEW, not a bug to fix.
- `sshfs:` remote scanning fetches each candidate file to a local staging
  copy and parses it with the same local tools (openssl/keytool); it does
  not execute those tools remotely. Demonstrated against one SSH target in
  this lab, not a real fleet.
- The asset registry (`lab/asset_registry.json`) is a static file matched by
  certificate CN or path prefix -- explicitly a CMDB stand-in. SSH bastions
  have no certificate and so no stable identifier for registry matching at
  all; left unmapped, not guessed at.
- The org policy (`lab/policy.json`) and remediation queue
  (`out/cbom-remediation.md`) are both fictional/local stand-ins for a real
  GRC policy engine and ticketing system (ServiceNow, Jira) respectively --
  the join/grouping logic is written so swapping either for the real API is
  a contained change, not a rearchitecture.
- Drift tracking keys off `(via, location)`, which is stable across runs for
  every surface except live network endpoints on randomized lab ports (the
  same instability asset-registry matching works around via certificate CN).

**Explicitly out of scope, not attempted as a mock:** real cloud KMS/HSM/TPM/
SPIFFE integration (needs actual cloud credentials and hardware this
environment has none of); true fleet-scale infrastructure across hundreds or
thousands of hosts (the `sshfs:` mechanism is real, but this lab has one
disposable SSH target, not a fleet); mobile app, firmware, or OT/embedded
device crypto discovery (no real artifacts of that kind available here); live
CMDB or ticketing-system API integration (the asset registry and remediation
queue are the honest, explicitly-labeled stand-ins).

## Enterprise-scale demo

```
./lab/enterprise_network.py &          # prints the live target list, Ctrl-C to tear down
# separately, a Vault instance populated with transit + pki + kv mounts
# (see "Try the full demo locally" above, plus a pki/root/generate/internal
# call and a secret/data/<path> write with a PEM private key as a value)
./demo3_enterprise.sh                  # drives orchestrator.py across all of it
```

Models a small but realistic estate: a DMZ edge gateway, a fully-migrated
service, an internal load balancer, a database tier, a legacy mainframe
bridge, a message broker, two SSH bastions, filesystem locations (including
a 3-tier cert chain with a weak intermediate, two Java keystores still on the
default password, and a third that's genuinely locked), codebases with
embedded keys, cross-checked path references, outdated dependency pins, and
a JWT `alg: none` bypass, and a Vault instance spanning three mount types --
one run, one CBOM, with ownership, policy, and remediation layered on top.

# Automating the First Draft of a Cryptographic Bill of Materials (CBOM)

### Why crypto discovery, not key swapping, is the real starting line for post-quantum migration — and how a clean-room prototype automatically produces a first-draft CBOM instead of waiting on a spreadsheet.

---

Given how fast AI capability has moved this year, most organizations should be fast-tracking their post-quantum cryptography migration — sooner rather than later, not on whatever multi-year roadmap seemed reasonable before autonomous AI agents entered the picture. "Harvest now, decrypt later" used to be a line in a slide deck. It is a credible near-term threat model now, and the honest gap in most organizations isn't between "we have a PQC strategy" and "we're fully migrated." It's between "we have a PQC strategy" and "we actually have a CBOM."

Every PQC program I've looked at, including conversations with people running one, starts at the same bottleneck: you cannot migrate cryptography you don't know you have, and you cannot prioritize a migration without a Cryptographic Bill of Materials — a structured inventory of exactly which algorithms, key sizes, and certificates are in use, where. The starting point for the entire effort is **crypto discovery**, and the deliverable that discovery should produce is a CBOM, not a slide or a spreadsheet of impressions.

The way most organizations build that first CBOM today is manual. Someone emails every system owner and asks them to self-report what cryptography their service uses, then a spreadsheet gets stitched together by hand. It's slow, incomplete, rarely double-checked, and the resulting document is stale before it has a second owner — which makes it a poor foundation for a CBOM, whose entire value depends on being accurate and current.

So I set out to build a showcase of what automatically generating that first-draft CBOM could actually look like — not another spreadsheet template, but something that goes and finds the answer itself, the way an attacker would reconnoiter a target, redirected entirely toward defense, and emits a standards-based CBOM as its output rather than a report someone still has to transcribe.

For architectural inspiration, I looked at **ARTEX**, an open-source, LLM-driven autonomous penetration testing framework that had drawn significant attention this year. ARTEX used a planner agent that breaks a target into a task graph, and worker agents that execute each task and report back so the planner can replan — recon, exploitation, and post-exploitation, end to end, without a human required at each step. It was released in July, intended for authorized testing. By November, the FBI had issued a flash alert about it, and Microsoft had attributed real intrusions to it being chained with conventional scanners to install remote-access tools on internet-facing systems. The original repository was taken down; forks continued to circulate.

I was not interested in running ARTEX itself — only in the planner/worker pattern it had demonstrated, and in testing a hypothesis: that the same architecture attackers were using to automate intrusions could be redirected toward something far less glamorous but genuinely necessary — automated crypto discovery for PQC remediation.

When I asked my AI assistant, Claude, to help source and install ARTEX so I could study it directly, it declined. Its reasoning was straightforward: there was no verified official repository left, what was circulating were unvetted forks of code pulled specifically because of real-world abuse, and no framing of the request changed that provenance problem. Once I redefined the scope — build a clean-room equivalent from the publicly documented architecture, with no exploitation capability of any kind, intended as an add-on for my organization's own existing ARTEX deployment, which my Cyber team already runs for threat monitoring — Claude agreed to help, and that scope held for the rest of the build: discovery and fingerprinting only, nothing resembling an attack capability.

## What we actually built

Here's the shape of it before the detail: one planner, four discovery surfaces, one shared CBOM output.

![Architecture: one planner/worker loop, four discovery surfaces (network, filesystem, application code, key vault), feeding one CycloneDX CBOM](architecture-diagram.png)

With the scope settled — a planner/worker harness following ARTEX's reported architecture, but with no exploitation task type at all — I checked what was already available on my own machine from an earlier security-lab setup. Everything needed was already installed: the recon toolchain a worker agent would plausibly shell out to, including nmap, openssl, and ssh-keyscan. The gap was architecture, not tooling.

The prototype, scaffolded clean-room in Python, consists of:

- **A planner** that dispatches each target by prefix — a bare host runs a `discover` task (an nmap scan of the top 100 ports) and — the only "intelligence" in the network path — replans based on what it finds: an open SSH port fans out into a `fingerprint_ssh` task, anything resembling TLS fans out into `fingerprint_tls`. The other three surfaces name exactly what to scan up front, so they skip straight to a leaf task.
- **Four workers.** `fingerprint_tls` runs `nmap --script ssl-enum-ciphers` for the supported cipher list, then a live `openssl s_client` handshake to capture the certificate and the actual negotiated key-exchange group — the only way to confirm a server is genuinely offering a post-quantum hybrid group such as `X25519MLKEM768` in practice, not just in configuration. `fingerprint_ssh` runs `nmap --script ssh2-enum-algos` plus `ssh-keyscan` for host keys and negotiated algorithms. A **filesystem worker** walks a directory for certificates, private keys, and SSH host keys. A **code worker** regex-scans application source for crypto API usage — weak patterns like MD5, DES, RC4, and ECB mode, and modern ones like AES-GCM and Ed25519. A **key-vault worker** queries a HashiCorp Vault Transit mount's key inventory over its HTTP API, which is where the most uncomfortable finding showed up: of five representative keys in a dev Vault instance, the one symmetric AES-256 key was fine, and all four asymmetric keys — RSA and ECDSA, covering document signing, API signing, and mTLS — were classical. Zero of four quantum-resistant, in a vault standing in for exactly the kind of key infrastructure a real organization already depends on.
- **An aggregator** that feeds every finding, from all four surfaces, into a single CycloneDX 1.6 CBOM, reusing an `Inventory` class already written for an earlier passive-traffic version of this work rather than re-deriving the schema from scratch, and applying the same SAFE/WEAK/UNKNOWN classification regardless of which surface a finding came from.
- **Two unfilled integration seams**, left deliberately as stubs: a "native worker" adapter for the case where the organization's internal ARTEX deployment exposes a way to register external workers, and a "pipeline" adapter for the case where it only supports post-processing its existing output. Which of those is true is not yet known, so the discovery logic depends on neither.

The choice of CycloneDX 1.6 as the output format, rather than a bespoke JSON structure, matters more than it might look. A homegrown schema produces a report only the tool that wrote it can read. CycloneDX gives the output a standard taxonomy — defined fields for algorithm family, primitive type, key length, certificate properties, and quantum-resistance classification — that other tools, dashboards, and downstream remediation workflows already know how to parse. A first-draft CBOM that can't be ingested by whatever governance, risk, or asset-management tooling the organization already runs isn't actually a first draft of anything; it's a one-off artifact that has to be manually re-keyed into the system that matters. Standardizing on CycloneDX from the first line of the aggregator was a deliberate bet that the output needs to plug into an ecosystem, not just look correct in a demo.

The first real run, against a local test server with a deliberately mismatched configuration — hybrid post-quantum key exchange, but still a classical RSA-2048 certificate — correctly returned:

```
PRIORITY  VIA  ENDPOINT          KEY EXCHANGE      AUTHENTICATION  REASON
MEDIUM    tls  127.0.0.1:8443    X25519MLKEM768    RSA-2048         key exchange is post-quantum, authentication is classical
```

That specific finding — post-quantum on one side, classical on the other — is likely the actual state of a meaningful fraction of "we've started our PQC migration" claims in production. No system-owner survey was ever going to catch "which half migrated." A direct handshake does, in one pass.

## Scaling it up: an enterprise-shaped lab

A single demo server proves the mechanism. It doesn't prove the approach holds up across the mess a real estate actually looks like, so I built a second, much larger lab modeled on a realistic organization rather than one endpoint:

- **Network, seven tiers.** A DMZ edge gateway (hybrid PQ key exchange, classical RSA-2048 cert — "migration in progress"), a checkout service that's actually finished the job (hybrid PQ kex, an ML-DSA-65 certificate — fully post-quantum, both sides), an internal load balancer on modern but entirely classical ECDSA, an orders database nobody's touched, a legacy mainframe bridge on a 1024-bit RSA certificate, a message broker doing static RSA key transport, and two SSH bastions — one upgraded to a post-quantum key-exchange algorithm, one not.
- **Filesystem, five locations.** `/etc/ssl` and `/etc/ssh` for the web tier and host keys, `/opt/app/certs` for service-mesh mTLS, `/var/lib/k8s/pki` for a Kubernetes cluster's own API-server and etcd certificates, `/mnt/backup/legacy` — a 1024-bit, SHA-1-signed certificate for a VPN gateway nobody's thought about since 2019, still sitting in a backup tarball — and `/opt/java-app`, two Java keystores that still open with the well-known Tomcat/Java default password, plus a third that's been properly protected and correctly comes back "locked," not silently skipped or guessed into.
- **Application code, five repositories, five languages.** The original legacy/modern Python pair, a Java utility class, a Go payments service with a partially completed migration (MD5 for a checksum, AES-GCM for the actual card data) that also references its own mTLS cert/key by path — a reference the filesystem scan independently confirms points at a real, weak key — a JavaScript mobile SDK keeping a legacy 3DES code path alive for old clients, and a C mainframe-bridge translation shim calling OpenSSL's `DES_ecb_encrypt` directly. One legacy module goes a step further than any weak algorithm: a real (if disposable) private key, pasted directly into source as a "local dev fallback" constant — the same anti-pattern the Vault scan below catches in a KV store, caught here in version control instead.
- **A real HashiCorp Vault instance with three mount types**, not one: a Transit mount with five managed keys (one symmetric, four asymmetric, all four classical), a PKI mount holding the organization's own internal root CA — RSA-2048, the trust anchor every certificate in the estate ultimately chains to — and a KV mount holding, as KV mounts in real organizations so often do, someone's private key pasted in as a plaintext secret instead of ever touching a real key-management engine.

One orchestrator run across all of it — eight network endpoints, seventeen certificates/keys/keystores on disk, five codebases, three Vault mount types — produced forty-three findings and one CBOM. The honest standout isn't any single weak cipher; it's that the organization's own root of trust is sitting right there in the same report as everything that depends on it, and that the same "key material where it shouldn't be" anti-pattern shows up independently in three unrelated places — a KV secret, a source file, and two keystores nobody ever rotated off the default password — instead of being the one thing nobody thought to check because "that's just infrastructure."

Building the deliberately weak tiers surfaced its own small, true story: modern OpenSSL (3.5 on this machine) won't start a TLS server with a 1024-bit certificate or a 3DES cipher at its default security level at all — not a warning, a hard refusal. Getting the mainframe-bridge tier to even exist as a test double required explicitly dropping `@SECLEVEL=0`, the same override a real administrator would need the day they actually have to talk to equipment that old. The good news for a discovery tool: once a weak endpoint is reachable at all, a plain client (no override needed on the probing side) still completes the handshake and reads exactly how weak it is — verification warnings don't block the read, they're data.

![Enterprise-scale setup: seven network tiers, four filesystem locations, five code repositories in five languages, and a three-mount-type HashiCorp Vault instance, all feeding one CBOM](architecture-diagram.png)

![A real recorded run across the full enterprise lab -- network, filesystem, code, and Vault -- in one orchestrator invocation](demo3.gif)

## How this would plug into a real ARTEX deployment

The prototype ships with two integration seams (`adapters.py`), left intentionally unfilled because I don't yet know which shape my organization's internal ARTEX deployment actually supports. Worth spelling out concretely what filling each one in would look like, since this is the part that turns a personal prototype into something the Cyber team could actually run:

- **If ARTEX's planner can register external workers** (a gRPC/REST/queue interface alongside however its own recon and exploitation workers are wired in), the `NativeWorkerAdapter` would register this agent's four task types — `discover`, `fingerprint_tls`, `fingerprint_ssh`, plus `scan_filesystem_certs`/`scan_code_crypto`/`scan_vault` — as additional worker capabilities. ARTEX's own planner would then dispatch crypto-discovery tasks the same way it dispatches its existing recon tasks, and every host ARTEX already touches for threat monitoring would get a crypto fingerprint for free, with no second scan of the network required.
- **If it only exposes what it's already found** (an export, a query API, a database view of hosts/ports/service banners from its own recon passes), the `PipelineAdapter` would consume that export directly — skip this agent's own `discover` step entirely, since ARTEX has already done equivalent port/service discovery, and seed `fingerprint_tls`/`fingerprint_ssh` tasks straight from its findings. This is the lower-integration-effort path: it asks nothing of ARTEX beyond read access to output it's already producing.

Either way, the boundary stays exactly where it was from the start: this agent only ever asks a server a question or reads a file. Whatever ARTEX's own deployment does on the exploitation side of the kill chain is out of scope for this integration in both directions — it's not a dependency of the discovery logic, and the discovery logic adds nothing to it.

## Writing the tests found two real bugs

Before pointing this at anything beyond localhost, I built a proper test suite: spin up servers with a known cryptographic configuration, run the real tools against them, and confirm the output matches what that configuration should produce. Nothing mocked — real nmap, real openssl, real ssh-keyscan, against real, disposable servers.

Writing the suite surfaced two bugs immediately:

1. The cipher-suite parser was silently finding zero ciphers, because nmap's script output prefixes every line with `|` and the parser wasn't stripping it — easy to miss in a demo where only the summary line is checked, and a serious defect for an inventory tool whose entire purpose is not missing things.
2. `ssh2-enum-algos` wasn't firing at all on a non-standard port, because nmap won't run an SSH-specific script until it has identified the service as SSH by version probe, not port number alone. Adding `-sV` to the scan resolved it.

With fourteen checks passing, the fifteenth — a legacy TLS 1.2 server using a classical RSA cipher — came back flagged `REVIEW` instead of the `HIGH` it should have received, because the "negotiated group" field that openssl only prints for TLS 1.3 was silently empty for anything older, with no fallback. The fix: for TLS 1.2 and earlier, parse the actual ephemeral key type from `openssl s_client`'s own output (`Peer Temp Key: ECDH, prime256v1...`) instead of leaving the field blank. All fifteen checks passed after that.

## A bug the recording caught

Once the prototype was working, I wanted to document it with real terminal recordings rather than static text — `asciinema` piped through `agg` to render a GIF, with no editing of what the tool actually printed.

The first recording came back wrong. The same command that had just worked correctly in a normal shell moments earlier returned `REVIEW` / `unknown` / zero certificates, as if the hybrid post-quantum handshake had vanished. The cause: `openssl s_client`, run without explicit input, defaults to reading from stdin as if it were an interactive session. In a normal terminal that resolves quickly enough not to matter. Under the recorder's pty, it blocked for roughly fifteen seconds waiting for input that was never coming, and the tool's own timeout returned a half-finished result — silently, with no error, indistinguishable from "this server has no interesting crypto to report."

That is a genuinely serious failure mode for a tool whose purpose is accurately reporting what cryptography a system is running. It was not a recording artifact — it was a real defect in any non-interactive context: cron jobs, CI pipelines, exactly the kind of automated orchestration this prototype is meant to eventually run under. The fix was a single line, routing stdin to `/dev/null`, and it is far better that this surfaced during a demo recording than after deployment into an actual pipeline.

## Where it actually stands

Fifteen checks passing against four known configurations is a start, not a finished result. What is real today:

- Live network fingerprinting for TLS and SSH, filesystem cert/key/keystore inventory (including Java `.jks`/`.p12`, tried against common default passwords), static code crypto scanning with embedded-key detection and cross-surface path correlation, and key-vault inventory across Vault's Transit, PKI, and KV mount types. No other infrastructure yet — no container image scanning, no cloud KMS beyond Vault, no non-TLS/SSH protocols.
- Tested against localhost and disposable lab servers, a seven-tier network topology, five filesystem locations (including three Java keystores), five codebases in five languages, and a real (if disposable) Vault instance spanning three mount types — all deliberately shaped like a realistic estate, but still a lab, not a production one.
- The code scanner is regex-based, not AST-based: it flags files for review, it doesn't produce a precise per-call usage count, and it can miss crypto usage that's aliased or constructed dynamically.
- Not integrated with any production ARTEX deployment — the two adapter seams are written and unfilled, pending clarity on what the organization's internal instance actually exposes.
- The TLS 1.2-and-earlier key-exchange attribution is a reasonable approximation, not a precise per-cipher mapping, and should be tightened before being relied on for anything consequential.

## Why this is worth publishing

The case for publishing this isn't "look what was built." A planner that fans out two task types based on an open-port scan is not a hard engineering problem. The case is narrower and, I think, more useful: if crypto discovery really is the bottleneck standing between every organization and a credible PQC timeline, the first draft of its CBOM has to stop being an annual email to system owners and start being something that runs continuously, on its own, in a standard format other tools can read — the same way adversaries already automate reconnaissance. Autonomous agents are being built either way — ARTEX demonstrated that beyond doubt this year — and the real choice left is whether that capability points exclusively at attack, or also gets pointed at the overdue work of drafting an accurate CBOM before "harvest now, decrypt later" becomes someone else's incident.

The most useful part of this exercise wasn't the code itself. It was defining a scope precisely enough that an AI assistant's own safety reasoning and a disciplined test suite — testing against known ground truth rather than trusting the happy path — caught two real bugs and one genuinely serious silent failure before any of it reached a system that mattered.

Using capable technology for defensive purposes isn't a slogan applied after the fact. It is the actual decisions about scope, made explicitly, before the first line of code is written.

---

*The working prototype — planner, workers, aggregator, test suite, and three real terminal recordings, including the full enterprise-scale run — along with an honest list of what's still missing, is here: https://claude.ai/artifact/4AfFcJ7kjjm7BdFRsRXpZh*

*This project is not affiliated with ARTEX, never ran its code, and incorporates none of it — only the publicly reported architecture, rebuilt from scratch and scoped to discovery only.*

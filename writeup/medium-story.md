# Automating the First Draft of a Cryptographic Bill of Materials (CBOM)

### Why crypto discovery, not key swapping, is the real starting line for post-quantum migration — and why this clean-room prototype is going out now, earlier than planned, instead of staying private until it felt more finished.

---

On December 2, 2026, Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle jointly endorsed NIST's post-quantum cryptography standards and backed US government guidance urging organizations to migrate "as soon as possible." The statement was triggered by Anthropic's own unreleased models surfacing a theoretical — not practical — quantum algorithm targeting the lattice math behind ML-KEM and ML-DSA, the standards most of this project's own classification logic treats as quantum-safe. Nothing is broken: reviewers found the attack costs vastly more computation than any quantum computer anyone can build, and a joint NSA/CISA/ONCD assessment explicitly said these advances "do not present an immediate and widespread threat." NIST's picks remain the right ones. But the NSA separately told national-security-system operators to speed up their migration anyway, and eight of the companies building the most capable AI systems on earth just told everyone else, in public, to stop waiting.

I had planned to keep developing this prototype quietly for a while longer. That changed this week. Every engineering leader who reads that headline is about to get some version of the same question from their own leadership — "where do we actually stand on post-quantum?" — and most of them are going to reach for the same manual, email-every-system-owner spreadsheet process this piece argues against, because that's what's on hand. Manual CBOM creation was never a credible long-term strategy. In a week when the same labs issuing this warning are also the ones demonstrating how fast autonomous AI can work a hard research problem, it's not a credible short-term one either. So this is going out now, in its honest "rough first cut" state: it won't solve anyone's PQC program by itself, but it can give a team that's about to be asked this question something real to run today instead of a blank spreadsheet.

**The code is open source today, not promised for later: https://github.com/rajiv2312/cbom-discovery-agent**

Every PQC program I've looked at, including conversations with people running one, starts at the same bottleneck underneath all of this: you cannot migrate cryptography you don't know you have, and you cannot prioritize a migration without a Cryptographic Bill of Materials — a structured inventory of exactly which algorithms, key sizes, and certificates are in use, where. The starting point for the entire effort is **crypto discovery**, and the deliverable that discovery should produce is a CBOM, not a slide or a spreadsheet of impressions.

The way most organizations build that first CBOM today is manual. Someone emails every system owner and asks them to self-report what cryptography their service uses, then a spreadsheet gets stitched together by hand. It's slow, incomplete, rarely double-checked, and the resulting document is stale before it has a second owner — which makes it a poor foundation for a CBOM, whose entire value depends on being accurate and current.

So I set out to build a showcase of what automatically generating that first-draft CBOM could actually look like — not another spreadsheet template, but something that goes and finds the answer itself, the way an attacker would reconnoiter a target, redirected entirely toward defense, and emits a standards-based CBOM as its output rather than a report someone still has to transcribe.

For architectural inspiration, I looked at **ARTEX**, an open-source, LLM-driven autonomous penetration testing framework that had drawn significant attention this year. ARTEX used a planner agent that breaks a target into a task graph, and worker agents that execute each task and report back so the planner can replan — recon, exploitation, and post-exploitation, end to end, without a human required at each step. It was released in July, intended for authorized testing. By November, the FBI had issued a flash alert about it, and Microsoft had attributed real intrusions to it being chained with conventional scanners to install remote-access tools on internet-facing systems. The original repository was taken down; forks continued to circulate.

I was not interested in running ARTEX itself — only in the planner/worker pattern it had demonstrated, and in testing a hypothesis: that the same architecture attackers were using to automate intrusions could be redirected toward something far less glamorous but genuinely necessary — automated crypto discovery for PQC remediation.

There was no verified official repository left to study directly — what was circulating were unvetted forks of code pulled specifically because of real-world abuse, a provenance problem no framing of the request would have changed. So I scoped the build around that constraint from the start: a clean-room equivalent built from the publicly documented architecture alone, with no exploitation capability of any kind. That scope held for the rest of the build: discovery and fingerprinting only, nothing resembling an attack capability.

## What we actually built

Here's the shape of it before the detail: one planner, four discovery surfaces, one shared CBOM output.

![Architecture: one planner/worker loop, four discovery surfaces (network, filesystem, application code, key vault), feeding one CycloneDX CBOM](architecture-diagram.png)

With the scope settled — a planner/worker harness following ARTEX's reported architecture, but with no exploitation task type at all — I checked what was already available on my own machine from an earlier security-lab setup. Everything needed was already installed: the recon toolchain a worker agent would plausibly shell out to, including nmap, openssl, and ssh-keyscan. The gap was architecture, not tooling.

One constraint shaped everything that follows: this is personal research, built outside any employer's infrastructure, which means there was no real enterprise network, filesystem estate, or production Vault instance to point this at. Rather than demo against one toy server and call it a day, I built a deliberately realistic stand-in — a multi-tier network, a realistic filesystem layout, multiple codebases, a real (if disposable) Vault instance — described in detail further down. It's not a substitute for testing against a real estate, but it's a far better proxy than a single localhost server, and it's the reason this prototype can make claims about enterprise-scale behavior at all.

The prototype, scaffolded clean-room in Python, consists of:

- **A planner** that dispatches each target by prefix — a bare host runs a `discover` task (an nmap scan of the top 100 ports) and — the only "intelligence" in the network path — replans based on what it finds: an open SSH port fans out into a `fingerprint_ssh` task, anything resembling TLS fans out into `fingerprint_tls`. The other three surfaces name exactly what to scan up front, so they skip straight to a leaf task.
- **Four workers.** `fingerprint_tls` runs `nmap --script ssl-enum-ciphers` for the supported cipher list, then a live `openssl s_client` handshake to capture the certificate and the actual negotiated key-exchange group — the only way to confirm a server is genuinely offering a post-quantum hybrid group such as `X25519MLKEM768` in practice, not just in configuration. `fingerprint_ssh` runs `nmap --script ssh2-enum-algos` plus `ssh-keyscan` for host keys and negotiated algorithms. A **filesystem worker** walks a directory for certificates, private keys, and SSH host keys. A **code worker** regex-scans application source for crypto API usage — weak patterns like MD5, DES, RC4, and ECB mode, and modern ones like AES-GCM and Ed25519. A **key-vault worker** queries a HashiCorp Vault Transit mount's key inventory over its HTTP API, which is where the most uncomfortable finding showed up: of five representative keys in a dev Vault instance, the one symmetric AES-256 key was fine, and all four asymmetric keys — RSA and ECDSA, covering document signing, API signing, and mTLS — were classical. Zero of four quantum-resistant, in a vault standing in for exactly the kind of key infrastructure a real organization already depends on.
- **An aggregator** that feeds every finding, from all four surfaces, into a single CycloneDX 1.6 CBOM, reusing an `Inventory` class already written for an earlier passive-traffic version of this work rather than re-deriving the schema from scratch, and applying the same SAFE/WEAK/UNKNOWN classification regardless of which surface a finding came from.
- **Two unfilled integration seams**, left deliberately as stubs: a "native worker" adapter for the case where a planner/worker platform like ARTEX's exposes a way to register external workers, and a "pipeline" adapter for the case where it only supports post-processing its existing output. Which shape any given deployment actually supports is platform-specific, so the discovery logic depends on neither.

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

## How this would plug into a larger agentic security platform

The prototype ships with two integration seams (`adapters.py`), left intentionally unfilled because which shape a given platform actually supports is specific to that deployment, not something this project can assume. Worth spelling out concretely what filling each one in would look like, since this is the part that turns a standalone prototype into something that runs alongside an existing security-automation pipeline:

- **If the platform's planner can register external workers** (a gRPC/REST/queue interface alongside however its own recon workers are wired in), the `NativeWorkerAdapter` would register this agent's task types — `discover`, `fingerprint_tls`, `fingerprint_ssh`, plus `scan_filesystem_certs`/`scan_code_crypto`/`scan_vault` — as additional worker capabilities. The platform's own planner would then dispatch crypto-discovery tasks the same way it dispatches its existing recon tasks, and every host it already touches would get a crypto fingerprint for free, with no second scan of the network required.
- **If it only exposes what it's already found** (an export, a query API, a database view of hosts/ports/service banners from its own recon passes), the `PipelineAdapter` would consume that export directly — skip this agent's own `discover` step entirely, since the platform has already done equivalent port/service discovery, and seed `fingerprint_tls`/`fingerprint_ssh` tasks straight from its findings. This is the lower-integration-effort path: it asks nothing of the platform beyond read access to output it's already producing.

Either way, the boundary stays exactly where it was from the start: this agent only ever asks a server a question or reads a file. Whatever such a platform does on the exploitation side of the kill chain is out of scope for this integration in both directions — it's not a dependency of the discovery logic, and the discovery logic adds nothing to it.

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

Fifteen checks passing against four known configurations was a start, not a finished result — and a first external review made that gap explicit. I took the prototype through a structured gap analysis against what a mature enterprise CBOM program actually requires, got back a precise, uncomfortable list, and then closed nearly all of it as real, working code rather than leaving it as a roadmap slide:

- **More network protocols.** Opportunistic TLS (SMTP, IMAP, POP3, FTP, LDAP, XMPP, and database wire protocols like MySQL and Postgres) is now fingerprinted the same way plain TLS is — and a service that offers no STARTTLS at all comes back as its own HIGH finding, not a silent miss, because "this talks in the clear" is exactly the kind of fact a CBOM exists to surface.
- **Certificate chains, not just leaf certs.** A bundle gets split into every tier and each one assessed independently, so a weak 1024-bit intermediate CA under a perfectly fine leaf and root doesn't get waved through because the endpoint "looked fine."
- **Supply chain, not just live services.** Dependency manifests (`requirements.txt`, `pom.xml`, `go.mod`, `package.json`) get checked against crypto libraries pinned to versions with a cited CVE or no post-quantum support, and what's actually installed on a host gets checked independently of what's declared — because "the manifest says 1.2.0" and "the box is actually running 1.2.0" are two different facts, and only one of them is usually true.
- **Code scanning that understands code, not just text.** Python source is now parsed as an AST, with import aliases resolved, so `from Crypto.Cipher import DES3; DES3.new(...)` is recognized as a real call — not just a literal string match that also flags a comment or a docstring mentioning the same algorithm by name, and misses the same call written through an alias.
- **Passive discovery**, for the network segments where running an active probe isn't an option: the same CBOM output, produced from a traffic capture instead of a live handshake.
- **A fleet-scale mechanism**, not just a single-host demo: the filesystem scan now also runs over a real SSH connection, so the gap between "this works on one box" and "this works across a fleet" is a connection detail, not a rewrite.
- **Business context.** An asset-registry layer joins every finding to a system name and an owning team — explicitly a stand-in for a real CMDB, written so swapping the lookup for an actual CMDB API call is a one-function change, not a rearchitecture.
- **A policy dimension, separate from PQC readiness.** An RSA-2048 certificate is merely WEAK, not urgent, under the project's own post-quantum classification — but it can still violate a stricter internal standard (a 3072-bit minimum, say) right now, today, independent of the post-quantum timeline entirely. Those are two different questions an enterprise asks, and this prototype now answers both instead of collapsing them into one scale.
- **Lifecycle tracking.** Two runs, diffed: what's newly broken, what got fixed, what's still outstanding. A CBOM that's regenerated once and never compared against its own history isn't a program, it's a photograph.
- **A remediation hand-off**, grouped by owner — a stand-in for a real ticketing integration (ServiceNow, Jira), with the same one-function-swap design as the asset registry.

What's explicitly *not* here, stated plainly rather than quietly skipped: real cloud KMS/HSM/TPM/SPIFFE integration (this needs actual credentials and hardware this project never had), true fleet-scale orchestration across thousands of hosts (the SSH mechanism is real, demonstrated against one host rather than a fleet), mobile/firmware/OT device crypto, live CMDB/ticketing API integration (the seams are built, not wired to a real system), and AST-based scanning for languages beyond Python. Those are the honest edges of what a weekend-plus-a-gap-analysis can responsibly claim, not gaps I tried to paper over.

96 of 96 checks pass today, across three real test suites — network/passive/remote-filesystem, filesystem/code/manifests/vault, and the governance layer — against real tools and disposable fixtures, nothing mocked.

## Built to be extended, not finished

None of the above was built as a one-off script bolted onto the last one. Every surface shares the same contract: a worker takes a task and returns a finding in one common shape, and the aggregator, the report, and the governance layer don't care which surface a finding came from. The practical result is that the seams that matter are small and named, not buried in the architecture:

- **A new discovery surface** — Kerberos, SNMP, a cloud KMS once there are real credentials to test against — is one function plus two registrations, with no changes needed anywhere else in the pipeline.
- **A new detection rule** is a row in a lookup table, not a change to control flow.
- **AST-based scanning for another language** — Go, Java, JavaScript — follows the exact template already proven out for Python: parse with the language's own AST, resolve import aliases, match on the resolved call name.
- **Every stand-in is designed to be replaced.** The asset registry reads a JSON file today; pointing it at a real CMDB is a one-function change. The remediation queue writes markdown today; pointing it at a real ticketing API is the same shape of change.
- **Two integration seams** are already written, generically, against the planner/worker pattern itself rather than against one specific platform — ready to be filled in once there's a concrete target to integrate against.

This is deliberately published as a rough first cut, not a finished product, because the whole point is that the next useful piece — a sixth language, a real CMDB hookup, a tighter detection rule — should be a small, legible change for whoever picks it up next, not a rewrite.

## Why this is worth publishing

The case for publishing this isn't "look what was built." A planner that fans out two task types based on an open-port scan is not a hard engineering problem. The case is narrower and, I think, more useful: if crypto discovery really is the bottleneck standing between every organization and a credible PQC timeline, the first draft of its CBOM has to stop being an annual email to system owners and start being something that runs continuously, on its own, in a standard format other tools can read — the same way adversaries already automate reconnaissance. Autonomous agents are being built either way — ARTEX demonstrated that beyond doubt this year — and the real choice left is whether that capability points exclusively at attack, or also gets pointed at the overdue work of drafting an accurate CBOM before "harvest now, decrypt later" becomes someone else's incident.

The most useful part of this exercise wasn't the code itself. It was defining a scope precisely enough, up front, that a disciplined test suite — testing against known ground truth rather than trusting the happy path — could catch two real bugs and one genuinely serious silent failure before any of it reached a system that mattered.

Using capable technology for defensive purposes isn't a slogan applied after the fact. It is the actual decisions about scope, made explicitly, before the first line of code is written.

---

*The full prototype — planner, workers, aggregator, governance layer, test suite, and the enterprise-scale lab it was proven against — is open source: https://github.com/rajiv2312/cbom-discovery-agent. Issues and pull requests are welcome; the test suites are the bar a contribution needs to clear, and "nothing mocked, real tools against real fixtures" is the one thing worth preserving as it grows.*

*This project is not affiliated with ARTEX, never ran its code, and incorporates none of it — only the publicly reported architecture, rebuilt from scratch and scoped to discovery only.*

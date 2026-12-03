# Automating the First Draft of a Cryptographic Bill of Materials (CBOM)

### In the age of AI, CBOM discovery should be automated with AI and validated by humans, not left to system owners filling in Excel sheets whose outputs are inconsistent, incomplete, and inaccurate by the time anyone reads them.

**Dr. Rajiv Mathur** · Principal Engineer, Cybersecurity · Independent research project. Views are my own.

---

## 00 Why now

On December 2, 2026, Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle jointly endorsed NIST's post-quantum cryptography standards and backed US government guidance urging organizations to migrate "as soon as possible."

> I had planned to keep developing this prototype quietly for a while longer. That changed this week. Every engineering leader who reads that headline is about to get some version of the same question from their own leadership, **"where do we actually stand on post-quantum?"**, and most are going to reach for the same manual, email-every-system-owner spreadsheet process this piece argues against, because that's what's on hand. Manual CBOM creation was never a credible long-term strategy. In a week when the same labs issuing this warning are also demonstrating how fast autonomous AI can work a hard research problem, it isn't a credible short-term one either. So this is going out now, in its honest **"rough first cut"** state: it won't solve anyone's PQC program by itself, but it can give a team that's about to be asked this question something real to run today instead of a blank spreadsheet.

**The code is open source today, not promised for later: [github.com/rajiv2312/cbom-discovery-agent](https://github.com/rajiv2312/cbom-discovery-agent)**

## 01 The observation

This year, security researchers and the FBI flagged **ARTEX**, an autonomous, LLM-driven pentesting agent: a planner that breaks a target into tasks, and workers that execute them and replan as findings come in. It got attention for the wrong reasons, real intrusions, a flash alert, a takedown that didn't stop its forks.

I never ran it, and no verified official repository was even left to study. What was worth studying wasn't the exploitation payload, it was the **architecture**: a planner/worker loop that can autonomously decompose "assess this target" into a task graph is a general capability, agnostic to what the worker is told to look for.

> So I scoped a narrower build from the publicly documented architecture alone, with no exploitation capability of any kind: **can that same pattern, recon only, do something boring and useful?** Specifically: find every place an organization is still relying on cryptography that won't survive a quantum-capable adversary, and produce a standard inventory of it.

One constraint shaped everything that follows: this is personal research, built outside any employer's infrastructure, so there was no real enterprise network or production Vault instance to point this at. Rather than demo against one toy server, I built a deliberately realistic stand-in, the enterprise-shaped lab in section 04 below, a far better proxy than a single localhost endpoint, and the reason this project can make claims about enterprise-scale behavior at all.

## 02 The architecture

Same planner/worker shape. Completely different worker set, and it grew a lot past the first prototype. At the highest level it is still one planner, a set of discovery workers, and one standard output:

- **Planner** (kept): decomposes a target into discovery tasks by prefix, replans network findings as they come in.
- **Discovery workers** (kept, expanded): `discover` / `tls` / `ssh` / `starttls`; `fs` / `sshfs` (filesystem, local and remote); `code` (AST-based) / `manifests` / `libs`; `pcap` (passive) / `vault`.
- **Exploitation** (never built).
- **Output:** one standard cryptographic bill of materials, CycloneDX, PQ-risk and org-policy flagged.

*The diagrams in this section and in section 04 are rendered in the [HTML version](https://rajiv2312.github.io/cbom-discovery-agent/writeup/cbom-discovery-writeup.html).*

### How a run flows

A run starts with a list of targets and ends with a CBOM. Everything in between is six stages, each a separate module so any one can be replaced without touching the others:

**Targets** (hosts, paths, vault URLs, capture files) → **Planner** (dispatch by prefix, replan on results) → **Workers** (11 task types, each returns findings) → **Aggregator** (findings to CycloneDX 1.6) → **Governance** (owner, policy, drift, remediation) → **Outputs** (CBOM, HTML report, remediation queue)

### The planner: dispatch, then replan

Each target names its own kind by prefix. A bare host is a network target, so the planner first schedules a `discover` task (an nmap scan of the top 100 ports), then **replans** from what comes back: an open SSH port fans out into a `fingerprint_ssh` task, anything that looks like TLS fans out into `fingerprint_tls`. That is the only real "intelligence" in the loop, and it is the part inherited from the planner/worker pattern. Every other target already says exactly what to scan, so it goes straight to a leaf task with no discovery step ahead of it. The orchestrator runs this plan, dispatch, replan loop locally.

### The workers: eleven task types, one contract

| Target | Worker | What it does |
|---|---|---|
| host | `discover` | nmap port scan, then fans out into TLS and SSH fingerprinting |
| `tls:` | `fingerprint_tls` | supported cipher list, then a live handshake to read the certificate and the key-exchange group actually negotiated |
| `ssh:` | `fingerprint_ssh` | key-exchange, host-key and cipher algorithms the server offers |
| `starttls:` | `fingerprint_starttls` | the same, for SMTP, IMAP, POP3, FTP, LDAP and XMPP; a service offering no STARTTLS is its own finding |
| `pcap:` | `scan_pcap` | passive discovery from a capture file, no probe sent |
| `fs:` | `scan_filesystem_certs` | certificates (including chains), private keys, SSH host keys, Java keystores |
| `sshfs:` | `scan_remote_filesystem` | the same walk, over a real SSH connection |
| `code:` | `scan_code_crypto` | call sites in source (AST for Python, regex elsewhere), embedded keys, JWT misuse |
| `manifests:` | `scan_dependency_manifests` | crypto libraries pinned below a version with a cited CVE or no PQC support |
| `libs:` | `scan_installed_crypto_libs` | what is actually installed and linked, not just declared |
| `vault:` | `scan_vault` | discovers mounts, then reads Transit keys, the PKI root CA, and KV secrets |

The workers do their reading with ordinary, well-understood tools (nmap, openssl, ssh-keyscan, file reads, the Vault HTTP API) rather than anything bespoke. What makes them interchangeable is the contract: every worker takes a `Task` and returns `Finding` rows in one common shape. The planner, aggregator and every later stage never need to know which surface a finding came from.

### The aggregator: one standard output

Findings from every surface are emitted as a single **CycloneDX 1.6** document, using the spec's own cryptographic-asset types (algorithm, certificate, related crypto material, protocol) rather than a homegrown schema, so the result drops into any CycloneDX-aware tool without translation. Network findings reuse the inventory logic from `pqwatch`, an earlier standalone TLS and SSH CBOM tool this project builds on instead of reimplementing; every other surface is emitted directly. All of them are classified with the same SAFE, WEAK or UNKNOWN vocabulary, and the detail the spec has no field for (the priority verdict and the reason for it) travels in CycloneDX's own `properties` extension points. Aggregation also produces a flat row list that every later stage reads.

### The governance layer: from "what is where" to "what do we do"

Discovery only answers where the cryptography is. Four small modules, each a stand-in for a real enterprise system and written to be swapped, answer the rest:

- **Ownership.** Joins each finding to a system and an owning team through an asset registry, a stand-in for a CMDB lookup. Network findings are matched on the certificate's subject name rather than a dialed address, because the address changes and the name doesn't.
- **Policy.** Checks findings against an organization crypto policy, a separate question from PQC classification: RSA-2048 is only WEAK in post-quantum terms but can fail a 3072-bit internal minimum today. A distinct advisory carries the NIST IR 8547 clock, so even a fully compliant classical certificate is flagged as being on a known deadline.
- **Drift.** Diffs two runs and reports what is newly HIGH, what has been resolved, and what is still outstanding, the question a single snapshot cannot answer.
- **Remediation.** Groups actionable findings by owner into a checklist, standing in for a ticketing integration.

### What comes out

One run produces the CycloneDX CBOM, a self-contained HTML report, and a remediation queue. A second run adds a drift report against the first. Two adapter seams, one for registering as a worker inside a larger planner/worker platform and one for consuming that platform's existing discovery output, are written but deliberately left unfilled, because which shape applies depends on a concrete platform this project doesn't have.

There is no code path in this project that can touch a system beyond asking it a question over a network protocol, reading a file, or querying a secrets API and reporting what's there. That's not a safety disclaimer bolted on afterward, it's the entire reason the worker set looks the way it does, 11 discovery surfaces in and still true.

## 03 What it actually finds

Pointed at a local test server, one pass: discover open ports, then fingerprint whatever's TLS or SSH on them.

**Before, raw tool output**

```
Negotiated TLS1.3 group: X25519MLKEM768
...
subject=CN=app.internal
Public Key Algorithm: rsaEncryption
Public-Key: (2048 bit)
Signature Algorithm: sha256WithRSAEncryption
```

*Needs a human to connect the dots.*

**After, CycloneDX CBOM entry**

```json
{
  "assetType": "protocol",
  "protocolProperties": { "type": "tls", "version": "1.3" },
  "properties": [
    { "name": "pqwatch:priority", "value": "MEDIUM" },
    { "name": "pqwatch:reason",
      "value": "key exchange is post-quantum,
                authentication is classical" }
  ]
}
```

*Machine-readable, remediation-ready.*

That one line (hybrid post-quantum key exchange, still-classical RSA certificate) is exactly the kind of half-migrated state most enterprises are quietly sitting in right now, and exactly the kind of thing a manual crypto inventory misses because nobody thought to ask "which half."

## 04 Proving it, in an environment I had to build

This is personal research. I don't have an enterprise environment to point this at: no production network, no real secrets vault, no estate of legacy systems carrying years of accumulated crypto debt, and no fleet of hosts. Even if I did, running discovery tooling against an employer's infrastructure is not something I'd do from a side project.

> So I built an environment that resembles an enterprise **in its essence, not its complexity**. The essence is the variety and the mess: some systems already post-quantum, some halfway through a migration, some classical, some quietly weak, with cryptography living in four different places (the network, the filesystem, application code, and a secrets vault) and the same anti-patterns turning up independently in more than one of them. The complexity (scale, thousands of hosts, live traffic, ownership politics) I did not try to fake.

Everything runs on one machine: local servers on loopback, disposable containers, a real but disposable HashiCorp Vault, and a single SSH host. What it has is the range of situations a real estate contains, so every discovery surface meets something it should catch, and something it should correctly leave alone. Here is what's in it:

- **Network, seven tiers.** A DMZ edge gateway mid-migration (hybrid post-quantum key exchange, still an RSA-2048 certificate), a checkout service that has finished the job (an ML-DSA-65 certificate), an internal load balancer on classical ECDSA, an orders database nobody has touched, a legacy mainframe bridge on a 1024-bit RSA certificate, a message broker doing static RSA key transport, and two SSH bastions, one with a post-quantum key exchange and one without.
- **Filesystem, five locations.** Web-tier and host keys, service-mesh mTLS certificates, a Kubernetes cluster's own PKI, a 1024-bit SHA-1 VPN certificate forgotten in a backup tarball, and Java keystores, two still opening with the well-known default password and one properly locked.
- **Application code, five repositories in five languages.** Python, Java, Go, JavaScript and C, each carrying a different legacy habit (MD5, 3DES, direct `DES_ecb_encrypt` calls), plus one private key pasted into source as a "local dev fallback."
- **HashiCorp Vault, three mount types.** A Transit mount whose four asymmetric keys are all classical, a PKI mount holding the organization's own internal root CA, and a KV mount with a private key sitting in plaintext.

| Surface | Scale | Posture in the lab |
|---|---|---|
| Network | 7 tiers, 8 endpoints | DMZ edge: hybrid PQ kex, RSA-2048 cert (amber). Checkout: hybrid PQ kex, ML-DSA-65 cert (green). Internal LB: classical ECDSA (amber). Orders DB (amber). Mainframe bridge: RSA-1024 (red). Message broker: static RSA key transport (red). SSH bastion with PQ kex (green). SSH bastion, classical (amber). |
| Filesystem | 5 locations | `/etc/ssl`, `/etc/ssh`; `/opt/app/certs` (mTLS); `/var/lib/k8s/pki`; `/mnt/backup/legacy`: RSA-1024, SHA-1 (red); `/opt/java-app`: keystores with default password (red) |
| Application code | 5 repos, 5 languages | Python, Java; Go: MD5 + AES-GCM (amber); JavaScript: 3DES path (red); C: `DES_ecb_encrypt` (red) |
| HashiCorp Vault | 3 mount types | Transit: 5 keys, 4 asymmetric all classical (amber); PKI: internal root CA, RSA-2048 (amber); KV: private key as plaintext secret (red) |

*Green is post-quantum, amber is classical or in progress, red is weak or exposed. The color-coded diagram is in the [HTML version](https://rajiv2312.github.io/cbom-discovery-agent/writeup/cbom-discovery-writeup.html).*

One orchestrator run across all of it produced 43 findings and one CBOM, with the organization's own root of trust sitting in the same report as everything that depends on it.

**What this does and doesn't show.** It shows the approach finds the right things across very different kinds of cryptographic sprawl. It does not show the approach holds up at the scale of a real enterprise, and I'd rather say that plainly than let the lab imply it.

To know it works rather than just look like it works, the test suites spin up real servers, real containers and real captures with a *known* cryptographic configuration (hybrid post-quantum TLS, classical TLS 1.2, a weak intermediate CA under a fine leaf and root, outdated library pins, a JWT accepting `alg: none`) and check the output against ground truth. Nothing mocked.

| **98/98** | **11** | **0** |
|---|---|---|
| checks passing, across three real test suites | discovery surfaces: network, filesystem, code, supply chain, vault | exploitation code paths, by design, recon and fingerprinting only |

*A real recorded run across the full enterprise-shaped lab (seven network tiers, five filesystem locations, five codebases in five languages, a three-mount-type Vault instance) in one orchestrator invocation:*

![A real recorded run across the full enterprise lab, network, filesystem, code, and Vault, in one orchestrator invocation](demo3.gif)

## 05 Closing the gaps, from prototype to something enterprise-shaped

The first version proved the mechanism on network fingerprinting alone. A structured gap review against real enterprise CBOM practice came back with a precise, uncomfortable list, and nearly all of it got closed as real, working code rather than left as a roadmap slide:

- **Opportunistic TLS.** SMTP, IMAP, POP3, FTP, LDAP, XMPP, and database wire protocols now fingerprint STARTTLS, a service offering none at all is its own HIGH finding, not a silent miss.
- **Certificate chains.** A bundle splits into every tier, assessed independently, a weak intermediate CA doesn't get waved through because the leaf and root look fine.
- **Supply chain.** Dependency manifests checked against cited CVEs and PQC-support cutoffs; what's actually installed checked independently of what's declared.
- **Code scanning that understands code.** Python is parsed as an AST with import aliases resolved, not matched by regex, so a call through an alias is caught and a comment mentioning the same algorithm by name isn't a false positive.
- **Passive discovery.** The same CBOM output, produced from a traffic capture instead of a live handshake, for the segments where an active probe isn't an option.
- **A fleet-scale mechanism.** The filesystem scan now also runs over a real SSH connection, the gap between "works on one box" and "works across a fleet" is a connection detail, not a rewrite.
- **Business context & policy.** Every finding joins to a system/owner via an asset-registry stand-in, and a separate org-policy check runs alongside the PQC classification, RSA-2048 is routinely WEAK-but-not-urgent in PQC terms, and can still fail a stricter 3072-bit org minimum right now.
- **Lifecycle & remediation.** Two runs diffed show what's newly broken, resolved, or still outstanding; findings group into a remediation queue by owner, a ticketing-integration stand-in.

Explicitly **not** attempted, stated plainly rather than quietly skipped: real cloud KMS/HSM/TPM/SPIFFE integration, true fleet-scale orchestration across thousands of hosts, mobile/firmware/OT device crypto, live CMDB/ticketing API integration, and AST-based scanning for languages beyond Python. Those need actual credentials, hardware, or fleets this project never had access to, flagged as out of scope rather than faked.

## 06 Built to be extended, not finished

None of the above was bolted on as a one-off script. Every surface shares one contract (a worker takes a task, returns a finding in one common row shape), so the aggregator, the report, and the governance layer don't care which surface a finding came from. The seams that matter are small and named:

- **A new discovery surface** (Kerberos, SNMP, a cloud KMS once there are real credentials to test against) is one function plus two registrations.
- **A new detection rule** is a row in a lookup table, not a change to control flow.
- **AST-based scanning for another language** follows the exact template already proven for Python: parse with the language's own AST, resolve import aliases, match on the resolved name.
- **Every stand-in is designed to be replaced**, pointing the asset registry at a real CMDB, or the remediation queue at a real ticketing API, is a one-function change each.

**What it needs to run.** Python 3 with the standard library only, nothing to `pip install`. The live network scans call system tools that are deliberately not bundled, so your own patched copies get used: `nmap` for port discovery, `openssl` for TLS and STARTTLS handshakes, and the OpenSSH client (`ssh-keyscan`, `ssh`, `scp`) for SSH host keys and remote file scans. The file, code, manifest, Vault and pcap scans need none of them. At startup it checks which tools your targets need and warns about any that are missing, rather than letting those scans fail quietly.

This is published as a rough first cut, deliberately, not a finished product, because the next useful piece should be a small, legible change for whoever picks it up, not a rewrite.

## 07 Why this, why now

NIST finalized its post-quantum signature and KEM standards, and in October 2026 finalized **IR 8547**: RSA, ECDSA, EdDSA and classical Diffie-Hellman are deprecated after 2030 *at every approved key size*, not just undersized ones, and disallowed under NIST standards after 2035. "Harvest now, decrypt later" isn't theoretical anymore, and the clock applies even to the crypto your own policy already calls compliant.

The honest bottleneck for most organizations isn't deciding to migrate, it's that nobody has a reliable, current answer to **"where is RSA/ECDSA/classical-DH actually still in use, across every service, right now?"** Spreadsheets maintained by hand go stale the week they're written. Autonomous discovery agents are being built either way, the ARTEX story proved that beyond doubt. The only real choice left is whether that capability gets pointed exclusively at attack, or also gets pointed at the unglamorous, overdue work of finding and fixing crypto debt before it becomes someone else's harvested ciphertext.

---

### Where this actually stands (no hand-waving)

- 98 of 98 checks pass, across three real test suites, against real tools, real disposable containers, and real fixtures, nothing mocked.
- Code scanning is AST-based for Python only; every other language still falls back to regex, with the false-positive risk that implies.
- The SSH-based remote-filesystem mechanism is real and tested against one disposable host, not a fleet of thousands.
- Not integrated with any production agentic security platform, the two adapter seams are written and unfilled, deliberately, pending a concrete integration target.
- Tested against disposable local/lab targets and containers shaped like a realistic estate, never an actual production environment.

**Explicitly out of scope, not attempted as a mock:** real cloud KMS/HSM/TPM/SPIFFE, true fleet-scale infrastructure, mobile/firmware/OT device crypto, live CMDB/ticketing API integration, Kerberos/SNMP/RDP protocol support.

---

The full prototype (planner, workers, aggregator, governance layer, test suite, and the enterprise-scale lab it was proven against) is open source:

**[github.com/rajiv2312/cbom-discovery-agent](https://github.com/rajiv2312/cbom-discovery-agent)**

Issues and pull requests welcome. The test suites are the bar a contribution needs to clear, "nothing mocked, real tools against real fixtures" is the one thing worth preserving as it grows.

`#PostQuantumCryptography` `#CBOM` `#CycloneDX` `#AgenticAI` `#OpenSource` `#SecurityResearch`

*All terminal and run recordings above are real, unedited runs of this project against lab test fixtures. Independent research project. Not built on, nor does it incorporate, any code from ARTEX or its forks, the architecture described is drawn from public reporting (FBI flash alert FLASH-20261113-001; Unit 42, Picus Security, Dark Reading coverage, 2026) and reimplemented from scratch, scoped to discovery and fingerprinting only. Views are my own.*

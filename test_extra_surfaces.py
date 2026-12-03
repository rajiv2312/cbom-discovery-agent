#!/usr/bin/env python3
"""Check the three non-network discovery surfaces -- filesystem certs/keys,
static code crypto scanning, and key-vault inventory -- against known,
disposable fixtures. Same ethos as test_agent_lab.py: nothing mocked. The
filesystem/code checks use the fixtures under lab/; the vault check starts
a real, disposable HashiCorp Vault dev container, creates real transit
keys, queries it over its real HTTP API, and tears it down.
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from tasks import Task                                            # noqa: E402
from workers_extra import (scan_filesystem_certs, scan_code_crypto, scan_vault,  # noqa: E402
                           scan_dependency_manifests, scan_installed_crypto_libs)
from aggregate import build_extra_components                       # noqa: E402

LAB = os.path.join(HERE, "lab")
checks = {}


def check(name, ok):
    checks[name] = bool(ok)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---- filesystem certs/keys --------------------------------------------------

def test_filesystem():
    finding = scan_filesystem_certs(Task(type="scan_filesystem_certs", target=os.path.join(LAB, "filesystem")))
    check("filesystem scan ran ok", finding.ok)
    certs = {c["subject"]: c for c in finding.data["certs"]}
    check("found the legacy RSA-1024 cert", "CN=legacy-internal-service.local" in certs)
    check("legacy cert correctly read as RSA-1024",
          certs.get("CN=legacy-internal-service.local", {}).get("bits") == 1024)
    check("legacy cert signature read as SHA-1",
          "sha1" in certs.get("CN=legacy-internal-service.local", {}).get("signature", "").lower())
    check("found the modern ECDSA cert", "CN=modern-internal-service.local" in certs)
    keys_by_type = {k["type"] for k in finding.data["keys"]}
    check("found at least one RSA and one ECDSA private key on disk", {"RSA"} <= keys_by_type
          and any(t.startswith("ECDSA") for t in keys_by_type))
    host_key_algos = {k["algorithm"] for k in finding.data["ssh_host_keys"]}
    check("found both ssh host key algorithms", {"RSA", "Ed25519"} <= host_key_algos)

    keystores = {os.path.basename(k["path"]): k for k in finding.data["keystores"]}
    check("found the JKS keystore and read it with the default password",
          keystores.get("app-keystore.jks", {}).get("password_was_default") is True)
    check("JKS keystore's entry correctly read as RSA-2048",
          any(e.get("key") == "RSA-2048" for e in keystores.get("app-keystore.jks", {}).get("entries", [])))
    check("found the PKCS12 keystore and read it with the default password",
          keystores.get("app-keystore.p12", {}).get("password_was_default") is True)
    check("PKCS12 keystore's entry correctly read as ECDSA",
          any(e.get("key", "").startswith("ECDSA")
              for e in keystores.get("app-keystore.p12", {}).get("entries", [])))
    check("properly-protected keystore correctly reported as locked, not guessed open",
          keystores.get("secure-truststore.p12", {}).get("locked") is True)

    chain_certs = [c for c in finding.data["certs"] if "fullchain" in c["path"]]
    check("cert-chain bundle parsed as 3 certificates, not just the leaf", len(chain_certs) == 3)
    by_position = {c["chain_position"]: c for c in chain_certs}
    check("chain: leaf correctly identified, not self-signed", by_position.get("leaf", {}).get("self_signed") is False)
    check("chain: weak RSA-1024 intermediate correctly identified by position",
          by_position.get("intermediate", {}).get("key") == "RSA-1024")
    check("chain: root correctly identified as self-signed", by_position.get("root", {}).get("self_signed") is True)

    components, _depends, rows = build_extra_components([finding])
    priorities = {r[3]: r[1] for r in rows}  # location -> priority
    reasons = {r[3]: r[8] for r in rows}
    legacy_crt = os.path.join(LAB, "filesystem", "etc", "ssl", "legacy-rsa1024.crt")
    check("aggregated: legacy RSA-1024/SHA-1 cert is HIGH", priorities.get(legacy_crt) == "HIGH")
    chain_intermediate = os.path.join(LAB, "filesystem", "opt", "app", "certs-chain", "fullchain.pem#intermediate")
    check("aggregated: weak intermediate flagged HIGH independent of its chain's leaf/root",
          priorities.get(chain_intermediate) == "HIGH"
          and "below the 2048-bit" in reasons.get(chain_intermediate, ""))
    jks_path = os.path.join(LAB, "filesystem", "opt", "java-app", "app-keystore.jks")
    check("aggregated: default-password JKS keystore flagged HIGH",
          priorities.get(jks_path) == "HIGH" and "default password" in reasons.get(jks_path, ""))
    secure_p12 = os.path.join(LAB, "filesystem", "opt", "java-app", "secure-truststore.p12")
    check("aggregated: properly-locked keystore flagged REVIEW, not silently skipped",
          priorities.get(secure_p12) == "REVIEW")
    check("aggregated CBOM components are valid JSON", json.loads(json.dumps(components)) == components)


def test_dependency_manifests():
    finding = scan_dependency_manifests(Task(type="scan_dependency_manifests", target=os.path.join(LAB, "codebase")))
    found = {(lib["ecosystem"], lib["name"]): lib for lib in finding.data["outdated_libraries"]}
    check("found outdated Python cryptography pin", ("python", "cryptography") in found)
    check("found outdated npm node-forge pin", ("npm", "node-forge") in found)
    check("found outdated Java Bouncy Castle pin", ("java", "bcprov-jdk15on") in found)
    check("found outdated Go x/crypto pin", ("go", "golang.org/x/crypto") in found)
    check("each flag carries a real, specific reason, not a generic warning",
          all(len(lib["reason"]) > 20 for lib in found.values()))

    _components, _depends, rows = build_extra_components([finding])
    check("aggregated: all outdated manifest pins are HIGH", len(rows) == 5 and all(r[1] == "HIGH" for r in rows))


def test_installed_libraries():
    finding = scan_installed_crypto_libs(Task(type="scan_installed_crypto_libs", target="localhost"))
    check("found openssl in the installed-library scan",
          any(l["name"] == "openssl" for l in finding.data["libraries"]))
    check("current OpenSSL on this host correctly not flagged weak",
          all(not l["weak"] for l in finding.data["libraries"] if l["name"] == "openssl"))


# ---- static code crypto scan -------------------------------------------------

def test_code_scan():
    finding = scan_code_crypto(Task(type="scan_code_crypto", target=os.path.join(LAB, "codebase")))
    check("code scan ran ok", finding.ok)
    hits_by_file = {}
    for h in finding.data["hits"]:
        hits_by_file.setdefault(os.path.basename(h["file"]), set()).add(h["algorithm"])
    check("found MD5 in the legacy Python module", "MD5" in hits_by_file.get("auth_tokens.py", set()))
    check("found DES/3DES in the legacy Python module", "DES/3DES" in hits_by_file.get("auth_tokens.py", set()))
    check("found RC4 in the legacy Python module", "RC4" in hits_by_file.get("auth_tokens.py", set()))
    check("found MD5 in the legacy Java file", "MD5" in hits_by_file.get("LegacyCipherUtil.java", set()))
    check("found ECB mode in the legacy Java file", "ECB mode" in hits_by_file.get("LegacyCipherUtil.java", set()))
    check("found AES-GCM in the modern module, no weak hits",
          "AES-GCM" in hits_by_file.get("session_crypto.py", set())
          and not any(h["status"] == "WEAK" for h in finding.data["hits"]
                      if os.path.basename(h["file"]) == "session_crypto.py"))

    _components, _depends, rows = build_extra_components([finding])
    by_file = {os.path.basename(r[3]): r[1] for r in rows}
    check("aggregated: legacy files flagged HIGH", by_file.get("auth_tokens.py") == "HIGH"
          and by_file.get("LegacyCipherUtil.java") == "HIGH")
    # Not HIGH (nothing actively broken) and not OK either: X25519/Ed25519
    # are today's best-practice classical curves, not post-quantum ones, so
    # REVIEW -- "fine for today, still on the PQC to-do list" -- is the
    # accurate bucket, not a false "fully done" OK.
    check("aggregated: modern-but-classical file flagged REVIEW, not falsely OK",
          by_file.get("session_crypto.py") == "REVIEW")
    check("aggregated: JWT gateway with alg=none bypass flagged HIGH", by_file.get("jwt_auth.py") == "HIGH")

    noise_hits = hits_by_file.get("comment_noise.py", set())
    check("AST scan: comments/strings merely naming MD5/DES/RC4 are not flagged "
          "(a regex scan would false-positive on this file; the AST scan only sees real calls)",
          not noise_hits & {"MD5", "DES/3DES", "RC4"})
    check("AST scan: the one real crypto call in that same file is still found",
          "SHA-256/384/512" in noise_hits)

    jwt_hits = {h["algorithm"] for h in finding.data["hits"] if os.path.basename(h["file"]) == "jwt_auth.py"}
    check("JWT scan: alg=none signature-bypass detected", "JWT alg=none accepted" in jwt_hits)
    check("JWT scan: RS256 asymmetric signing detected (classical, PQ-exposed)",
          "JWT RS/ES/PS256+ (asymmetric signing)" in jwt_hits)
    check("JWT scan: HS256 symmetric signing correctly not flagged weak",
          "JWT HS256+ (symmetric signing)" in jwt_hits
          and not any(h["algorithm"] == "JWT HS256+ (symmetric signing)" and h["status"] == "WEAK"
                      for h in finding.data["hits"] if os.path.basename(h["file"]) == "jwt_auth.py"))


# ---- key references: embedded keys and path references to key material ----

def test_key_references():
    code = scan_code_crypto(Task(type="scan_code_crypto", target=os.path.join(LAB, "codebase")))
    check("code scan found the embedded private key", any(
        r["kind"] == "embedded_key" and os.path.basename(r["file"]) == "dev_fallback_key.py"
        for r in code.data["key_references"]))
    path_refs = [r for r in code.data["key_references"] if r["kind"] == "path_reference"]
    check("code scan found the mTLS cert/key path references in tls_config.go", len(
        [r for r in path_refs if os.path.basename(r["file"]) == "tls_config.go"]) == 2)

    fs = scan_filesystem_certs(Task(type="scan_filesystem_certs", target=os.path.join(LAB, "filesystem")))
    _components, _depends, rows = build_extra_components([fs, code])
    by_location = {r[3]: r[8] for r in rows}

    embedded_loc = next(f"{r['file']}:{r['line']}" for r in code.data["key_references"]
                         if r["kind"] == "embedded_key")
    check("aggregated: embedded key flagged as pasted-into-source, not vault/file-loaded",
          "pasted directly into source" in by_location.get(embedded_loc, ""))

    crt_loc = next(f"{r['file']}:{r['line']}" for r in path_refs if r["referenced_path"].endswith(".crt"))
    check("aggregated: code's cert-path reference cross-checked and confirmed against the filesystem scan",
          "confirmed by the filesystem scan" in by_location.get(crt_loc, ""))


# ---- key vault inventory, real disposable Vault dev container --------------

def vault_ready(url):
    try:
        with urllib.request.urlopen(f"{url}/v1/sys/health", timeout=1) as resp:
            return resp.status in (200, 429)
    except (urllib.error.URLError, OSError):
        return False


def vault_api(url, token, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{url}{path}", data=data, method=method,
                                  headers={"X-Vault-Token": token})
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read()
        return json.loads(body) if body else {}


def test_vault():
    if subprocess.run(["which", "docker"], capture_output=True).returncode != 0:
        check("vault test skipped (docker not available)", True)
        return

    port = free_port()
    token = "test-root-token"
    name = f"pqc-vault-test-{port}"
    url = f"http://127.0.0.1:{port}"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "-p", f"{port}:8200",
                    "-e", f"VAULT_DEV_ROOT_TOKEN_ID={token}",
                    "-e", "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
                    "hashicorp/vault:latest", "server", "-dev"],
                   capture_output=True, check=True)
    try:
        for _ in range(30):
            if vault_ready(url):
                break
            time.sleep(1)
        else:
            check("vault container became ready", False)
            return

        vault_api(url, token, "POST", "/v1/sys/mounts/transit", {"type": "transit"})
        vault_api(url, token, "POST", "/v1/transit/keys/pan-encryption", {"type": "aes256-gcm96"})
        vault_api(url, token, "POST", "/v1/transit/keys/doc-signing", {"type": "rsa-2048"})
        vault_api(url, token, "POST", "/v1/transit/keys/mtls-signing", {"type": "ecdsa-p256"})

        vault_api(url, token, "POST", "/v1/sys/mounts/pki", {"type": "pki"})
        vault_api(url, token, "POST", "/v1/pki/root/generate/internal",
                  {"common_name": "Test Root CA", "key_type": "rsa", "key_bits": 2048})

        vault_api(url, token, "POST", "/v1/secret/data/leaked",
                  {"data": {"oops": "-----BEGIN PRIVATE KEY-----\nMIIBVQ...fake...\n-----END PRIVATE KEY-----"}})

        os.environ["VAULT_TOKEN"] = token
        finding = scan_vault(Task(type="scan_vault", target=url))
        check("vault scan ran ok against the real container", finding.ok)
        by_mount = {m["mount"]: m for m in finding.data.get("mounts", [])}

        transit_keys = {k["name"]: k for k in by_mount.get("transit", {}).get("keys", [])}
        check("found the symmetric AES-256 key", transit_keys.get("pan-encryption", {}).get("type") == "aes256-gcm96")
        check("AES-256 key classified OK (quantum-resistant symmetric)",
              transit_keys.get("pan-encryption", {}).get("status") == "OK")
        check("found the RSA-2048 key, classified WEAK",
              transit_keys.get("doc-signing", {}).get("type") == "rsa-2048"
              and transit_keys.get("doc-signing", {}).get("status") == "WEAK")
        check("found the ECDSA-P256 key, classified WEAK",
              transit_keys.get("mtls-signing", {}).get("type") == "ecdsa-p256"
              and transit_keys.get("mtls-signing", {}).get("status") == "WEAK")

        check("found the PKI mount's root CA, classified as classical RSA",
              by_mount.get("pki", {}).get("ca", {}).get("key") == "RSA-2048")
        check("found the leaked private key in the KV store",
              len(by_mount.get("secret", {}).get("exposed_private_keys", [])) == 1)

        _components, _depends, rows = build_extra_components([finding])
        by_location = {r[3]: r[1] for r in rows}
        check("aggregated: AES key is OK, both asymmetric keys are HIGH",
              by_location.get("transit/pan-encryption") == "OK"
              and by_location.get("transit/doc-signing") == "HIGH"
              and by_location.get("transit/mtls-signing") == "HIGH")
        check("aggregated: root CA is HIGH", by_location.get("pki/ca") == "HIGH")
        check("aggregated: leaked KV private key is HIGH",
              by_location.get("secret/leaked") == "HIGH")
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def main():
    test_filesystem()
    test_dependency_manifests()
    test_installed_libraries()
    test_code_scan()
    test_key_references()
    test_vault()

    print("\ncrypto-discovery-agent extra-surfaces results")
    for name, ok in checks.items():
        print(f"  {'pass' if ok else 'FAIL'}  {name}")
    print(f"{sum(checks.values())}/{len(checks)} passed")
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()

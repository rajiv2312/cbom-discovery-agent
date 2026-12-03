"""Three additional discovery surfaces beyond live network fingerprinting:
filesystem certs/keys, static application-code crypto usage, and key-vault
inventories. Same contract as worker.py -- each function takes a Task and
returns a Finding -- so they slot into the same planner/worker loop and the
same aggregator without the orchestrator caring where a target came from.
"""
import ast
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import json

from tasks import Finding

TIMEOUT = 30
MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor"}


def run(cmd, timeout=TIMEOUT, input_=b""):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, input=input_)


# ---- scan_filesystem_certs: certs, private keys, and SSH host keys on disk -

CERT_EXT = (".pem", ".crt", ".cer")
KEY_EXT = (".pem", ".key")


def _cert_info_from_pem(pem_bytes):
    der = run(["openssl", "x509", "-outform", "DER"], input_=pem_bytes).stdout
    if not der:
        return None
    text = run(["openssl", "x509", "-inform", "DER", "-noout", "-nameopt", "RFC2253",
                "-subject", "-issuer", "-text"], input_=der).stdout.decode(errors="replace")

    def find(pattern, default="unknown"):
        m = re.search(pattern, text, re.M)
        return m.group(1).strip() if m else default

    key = find(r"Public Key Algorithm: (.+)$")
    bits = find(r"Public-Key: \((\d+) bit\)", None)
    curve = find(r"NIST CURVE: (.+)$", None)
    key_name = {"rsaEncryption": f"RSA-{bits}", "id-ecPublicKey": f"ECDSA-{curve}"}.get(key, key)
    subject, issuer = find(r"^subject=(.*)$"), find(r"^issuer=(.*)$")
    return {
        "der_hex": der.hex(),
        "subject": subject,
        "issuer": issuer,
        "self_signed": subject == issuer,
        "key": key_name,
        "bits": int(bits) if bits else None,
        "signature": find(r"Signature Algorithm: (.+)$"),
    }


def _parse_cert_chain(pem_bytes):
    """A .crt/.pem file can hold a full chain, not just one leaf cert --
    very common for an intermediate-signed service cert bundled with its
    issuing CA for clients that don't already trust it. Each certificate in
    the file is parsed and assessed on its own: a chain's root and leaf can
    both be fine while a weak intermediate in the middle goes unnoticed if
    only the first certificate in the file is ever looked at, which is what
    a naive single-cert parse does.
    """
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                         pem_bytes.decode(errors="replace"), re.S)
    chain = []
    for block in blocks:
        info = _cert_info_from_pem(block.encode())
        if info:
            chain.append(info)
    for i, info in enumerate(chain):
        info["chain_position"] = "leaf" if i == 0 else ("root" if info["self_signed"] else "intermediate")
        info["chain_length"] = len(chain)
    return chain


def _private_key_info(path):
    data = open(path, "rb").read()
    if b"ENCRYPTED" in data[:200]:
        return {"path": path, "type": "unknown", "encrypted": True}
    out = run(["openssl", "pkey", "-in", path, "-noout", "-text"], input_=data).stdout.decode(errors="replace")
    if not out:
        return None
    if "ED25519" in out:
        return {"path": path, "type": "Ed25519", "bits": 256}
    if "ASN1 OID" in out:
        curve_m = re.search(r"ASN1 OID: (\S+)", out)
        return {"path": path, "type": f"ECDSA-{curve_m.group(1)}" if curve_m else "ECDSA", "bits": None}
    if "modulus:" in out:
        bits_m = re.search(r"Private-Key: \((\d+) bit", out)
        return {"path": path, "type": "RSA", "bits": int(bits_m.group(1)) if bits_m else None}
    return {"path": path, "type": "unknown", "bits": None}


SSH_PUB_ALGOS = {
    "ssh-rsa": ("RSA", None), "ssh-ed25519": ("Ed25519", 256),
    "ecdsa-sha2-nistp256": ("ECDSA-P256", 256), "ecdsa-sha2-nistp384": ("ECDSA-P384", 384),
    "ssh-dss": ("DSA", None),
}

# Java keystores (.jks/.p12/.pfx) are where most real enterprise Java/Tomcat
# services actually keep their certs and keys -- raw PEM on disk is the
# minority case once Java's in the picture. `keytool` reads both formats
# with one consistent, parseable -list -v output. Real keystores are
# password-protected, so a handful of extremely common defaults are tried;
# a keystore that doesn't open with any of them is reported as locked
# rather than skipped silently -- and one that DOES open with the Java/
# Tomcat default is itself a separate, genuine finding, independent of
# whatever crypto is inside it.
KEYSTORE_EXT = (".jks", ".p12", ".pfx")
KEYSTORE_DEFAULT_PASSWORDS = ["changeit", "", "password", "123456"]


def _keytool_list(path, storetype, password):
    out = run(["keytool", "-list", "-v", "-keystore", path, "-storetype", storetype,
               "-storepass", password], timeout=15)
    if out.returncode != 0:
        return None
    return out.stdout.decode(errors="replace")


def _parse_keytool_output(text):
    entries = []
    for block in re.split(r"\nAlias name: ", text)[1:]:
        alias = block.split("\n", 1)[0].strip()
        entry_type = re.search(r"Entry type:\s*(\S+)", block)
        sig = re.search(r"Signature algorithm name:\s*(.+)", block)
        ec = re.search(r"Subject Public Key Algorithm:\s*(\d+)-bit EC \((\S+)\) key", block)
        plain = re.search(r"Subject Public Key Algorithm:\s*(\d+)-bit (\w+) key", block)
        key = f"ECDSA-{ec.group(2)}" if ec else \
              (f"{plain.group(2)}-{plain.group(1)}" if plain else None)
        entries.append({
            "alias": alias,
            "entry_type": entry_type.group(1) if entry_type else "unknown",
            "signature": sig.group(1).strip() if sig else None,
            "key": key,
        })
    return entries


def _keystore_info(path):
    storetype = "JKS" if path.endswith(".jks") else "PKCS12"
    for pw in KEYSTORE_DEFAULT_PASSWORDS:
        text = _keytool_list(path, storetype, pw)
        if text is not None:
            return {"path": path, "type": storetype, "locked": False,
                    "password_was_default": pw in ("changeit", "", "password", "123456"),
                    "password_guessed": pw if pw else "(empty)",
                    "entries": _parse_keytool_output(text)}
    return {"path": path, "type": storetype, "locked": True, "entries": []}


def scan_filesystem_certs(task):
    root = task.target
    certs, keys, ssh_host_keys, keystores, errors = [], [], [], [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                if re.match(r"ssh_host_.*_key\.pub$", name):
                    line = open(path).read().strip()
                    parts = line.split()
                    if len(parts) >= 1 and parts[0] in SSH_PUB_ALGOS:
                        algo, bits = SSH_PUB_ALGOS[parts[0]]
                        ssh_host_keys.append({"path": path, "algorithm": algo, "bits": bits})
                    continue
                if re.match(r"ssh_host_.*_key$", name):
                    continue  # private half of the pair above; algorithm already captured
                if name.endswith(KEYSTORE_EXT):
                    keystores.append(_keystore_info(path))
                    continue
                if name.endswith(CERT_EXT):
                    data = open(path, "rb").read()
                    if b"BEGIN CERTIFICATE" in data:
                        for info in _parse_cert_chain(data):
                            info["path"] = path
                            certs.append(info)
                        continue
                if name.endswith(KEY_EXT):
                    data = open(path, "rb").read(64)
                    if b"PRIVATE KEY" in data or b"PRIVATE KEY" in open(path, "rb").read(200):
                        info = _private_key_info(path)
                        if info:
                            keys.append(info)
            except Exception as e:
                errors.append(f"{path}: {e}")
    return Finding(task, ok=True, data={"root": root, "certs": certs, "keys": keys,
                                         "ssh_host_keys": ssh_host_keys, "keystores": keystores,
                                         "errors": errors})


# ---- scan_remote_filesystem: the above, over a real SSH connection --------
#
# Every surface above runs against a local path. A real fleet is hundreds or
# thousands of hosts, none of which this process has a local filesystem view
# of -- the only way in is credentialed remote access. This fetches each
# candidate file over a genuine SSH connection (key-based, no password) and
# hands it to the exact same parsing helpers scan_filesystem_certs() uses, so
# a weak cert looks identical whether it was found on disk here or on a
# remote host -- "fleet-scale" in mechanism, demonstrated against one SSH
# target rather than thousands, since this environment has no fleet to point
# it at.
def _ssh_opts():
    opts = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes"]
    identity = os.environ.get("CRYPTOAGENT_SSH_KEY")
    if identity:
        opts += ["-i", identity]
    return opts


def scan_remote_filesystem(task):
    # target: "user@host:port:remote_dir", e.g. "fleet@127.0.0.1:2299:/tmp/remote-certs"
    parts = task.target.split(":")
    if len(parts) != 3:
        return Finding(task, ok=False, error="expected user@host:port:remote_dir")
    userhost, port, remote_dir = parts

    # ssh concatenates trailing args into one string the remote shell
    # re-parses -- a bare "(" would need remote-side shell quoting, so the
    # whole find expression is passed as a single pre-quoted argument instead.
    remote_find = (f"find {remote_dir} -type f \\( -name '*.pem' -o -name '*.crt' -o -name '*.cer' "
                    f"-o -name '*.key' -o -name '*.jks' -o -name '*.p12' -o -name '*.pfx' \\)")
    find_cmd = ["ssh", "-p", port, *_ssh_opts(), userhost, remote_find]
    try:
        out = run(find_cmd, timeout=30)
    except Exception as e:
        return Finding(task, ok=False, error=f"ssh connection failed: {e}")
    if out.returncode != 0:
        return Finding(task, ok=False, error=f"remote find failed: {out.stderr.decode(errors='replace')[:300]}")

    remote_files = [l.strip() for l in out.stdout.decode(errors="replace").splitlines() if l.strip()]
    certs, keys, keystores, errors = [], [], [], []
    with tempfile.TemporaryDirectory(prefix="cryptoagent-remote-") as tmp:
        for rpath in remote_files:
            local = os.path.join(tmp, os.path.basename(rpath))
            label = f"{userhost}:{rpath}"  # where this is reported as found, not the local staging path
            fetch = subprocess.run(["scp", "-P", port, *_ssh_opts(), f"{userhost}:{rpath}", local],
                                   capture_output=True, timeout=30)
            if fetch.returncode != 0 or not os.path.exists(local):
                errors.append(f"{label}: fetch failed")
                continue
            try:
                if rpath.endswith(KEYSTORE_EXT):
                    info = _keystore_info(local)
                    info["path"] = label
                    keystores.append(info)
                    continue
                data = open(local, "rb").read()
                if b"BEGIN CERTIFICATE" in data:
                    for c in _parse_cert_chain(data):
                        c["path"] = label
                        certs.append(c)
                elif b"PRIVATE KEY" in data:
                    info = _private_key_info(local)
                    if info:
                        info["path"] = label
                        keys.append(info)
            except Exception as e:
                errors.append(f"{label}: {e}")
    return Finding(task, ok=True, data={"root": f"{userhost}:{remote_dir}", "certs": certs, "keys": keys,
                                         "ssh_host_keys": [], "keystores": keystores,
                                         "files_scanned": len(remote_files), "errors": errors})


# ---- scan_code_crypto: static regex scan for crypto API usage -------------

# Each rule: (label, regex, status) where status is one of SAFE/WEAK/UNKNOWN,
# matching the vocabulary pqwatch/cbom.py already uses.
CODE_RULES = [
    ("MD5", r"\bMD5\b|hashlib\.md5|MessageDigest\.getInstance\(\s*[\"']MD5[\"']", "WEAK"),
    ("SHA-1", r"\bSHA1\b|hashlib\.sha1|MessageDigest\.getInstance\(\s*[\"']SHA-?1[\"']", "WEAK"),
    ("DES/3DES", r"\bDES3?\b|DES_\w+|des-ede3|TripleDES|Cipher\.getInstance\(\s*[\"']DES", "WEAK"),
    ("RC4", r"\bARC4\b|\bRC4\b", "WEAK"),
    ("ECB mode", r"MODE_ECB|/ECB/|_ecb_encrypt", "WEAK"),
    ("RSA <2048", r"RSA\.generate\(\s*1024\s*\)|RSA.*1024.?bit", "WEAK"),
    ("AES-GCM", r"AESGCM|AES/GCM|MODE_GCM|NewGCM", "SAFE"),
    ("X25519", r"\bX25519\b", "SAFE_CLASSICAL"),
    ("Ed25519", r"\bEd25519\b", "SAFE_CLASSICAL"),
    ("SHA-256/384/512", r"hashlib\.sha(256|384|512)|SHA-?(256|384|512)", "OK"),
    ("ML-KEM / Kyber", r"ML-?KEM|Kyber", "SAFE"),
    ("ML-DSA / Dilithium", r"ML-?DSA|Dilithium", "SAFE"),
    # A JWT/token library's signing algorithm determines both its PQ exposure
    # (RS/ES/PS* are classical asymmetric, same exposure as any RSA/ECDSA
    # signature elsewhere in this project) and, separately, whether signature
    # verification is disabled outright -- "alg: none" is a real, recurring
    # vulnerability class (CVE-2015-9235 and its many re-discoveries), not a
    # PQ-readiness question, but it's still a crypto finding this scan should
    # not walk past.
    ("JWT alg=none accepted", r"algorithms?\s*=\s*\[[^\]]*[\"']none[\"']|[\"']alg[\"']\s*:\s*[\"']none[\"']|"
                               r"[\"']?verify_signature[\"']?\s*[:=]\s*False|"
                               r"jwt\.decode\([^)]*verify\s*=\s*False", "WEAK"),
    ("JWT RS/ES/PS256+ (asymmetric signing)", r"algorithms?\s*=\s*\[?[\"'](RS|ES|PS)(256|384|512)[\"']|"
                                               r"SignatureAlgorithm\.(RS|ES|PS)(256|384|512)", "WEAK"),
    ("JWT HS256+ (symmetric signing)", r"algorithms?\s*=\s*\[?[\"']HS(256|384|512)[\"']|"
                                        r"SignatureAlgorithm\.HS(256|384|512)", "OK"),
]
_COMPILED_RULES = [(label, re.compile(pattern, re.IGNORECASE), status) for label, pattern, status in CODE_RULES]

CODE_EXTENSIONS = (".py", ".java", ".go", ".js", ".ts", ".c", ".cpp", ".cs", ".rb", ".php")

# Two different ways a repo's relationship to *actual key material* shows up,
# distinct from which algorithm it calls: (a) a private key pasted directly
# into source as a string literal -- a real, common anti-pattern, not a
# hypothetical -- and (b) a path to a cert/key file the code loads at
# runtime, which doesn't expose the key itself but is worth correlating
# against what the filesystem surface actually found at that path (does the
# reference point at something that exists, and if so, how weak is it?).
EMBEDDED_KEY_PATTERN = re.compile(r"-----BEGIN ([A-Z ]*PRIVATE KEY|RSA PRIVATE KEY)-----")
KEY_PATH_REFERENCE_PATTERN = re.compile(
    r"""["']((?:/|\./|\.\./|[A-Za-z]:\\)?[\w./\\-]+\.(?:pem|key|crt|cer|p12|pfx|jks))["']""")

# ---- AST-based scanning for Python, in place of the regex rules above -----
#
# A regex rule matches "MD5" wherever it appears -- including in a comment
# saying *not* to use it, a string that happens to contain the word, or a
# variable named `md5_migration_done`. For Python, where the standard
# library's own `ast` module is right there, resolving each `Call` node to
# the dotted name it actually invokes (hashlib.md5, Crypto.Cipher.DES.new,
# ...) finds only real calls to those APIs -- not every token that mentions
# them. Every other language here stays on the regex rules: building an
# equivalent resolver for Java/Go/JS/C's own syntax is real, separate work
# this pass doesn't attempt, and that gap is called out as such, not quietly
# left looking equivalent.
PYTHON_CALL_RULES = {
    "hashlib.md5": ("MD5", "WEAK"), "hashlib.sha1": ("SHA-1", "WEAK"),
    "hashlib.sha256": ("SHA-256/384/512", "OK"), "hashlib.sha384": ("SHA-256/384/512", "OK"),
    "hashlib.sha512": ("SHA-256/384/512", "OK"),
    "Crypto.Cipher.DES.new": ("DES/3DES", "WEAK"), "Crypto.Cipher.DES3.new": ("DES/3DES", "WEAK"),
    "Crypto.Cipher.ARC4.new": ("RC4", "WEAK"), "Crypto.Cipher.AES.new": (None, None),  # checked via mode kwarg below
    "jwt.decode": (None, None),  # checked via kwargs below
    "jwt.encode": (None, None),
}
PYTHON_MODE_ECB_NAMES = {"MODE_ECB"}


def _import_aliases(tree):
    """Maps a name as used in this file back to where it was actually
    imported from -- `from Crypto.Cipher import DES3` is far more common
    real-world Python than spelling out `Crypto.Cipher.DES3.new(...)` every
    time, so resolving call names without this would miss most real code."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _resolve(name, aliases):
    head, _, rest = name.partition(".")
    resolved = aliases.get(head, head)
    return f"{resolved}.{rest}" if rest else resolved


def _dotted_name(node):
    """ast.Attribute/Name chain -> 'module.sub.attr', or None if it isn't one
    (e.g. the callee is itself the result of another call)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    else:
        return None
    return ".".join(reversed(parts))


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _ast_scan_python(path, text):
    """Returns hits in the same shape scan_code_crypto's regex path uses, or
    None if the file can't be parsed (syntax error, Python 2 source, a
    non-UTF8-clean file) -- callers fall back to the regex rules in that case."""
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError):
        return None
    aliases = _import_aliases(tree)
    hits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        raw_name = _dotted_name(node.func)
        if not raw_name:
            continue
        name = _resolve(raw_name, aliases)
        short = name.split(".")[-1]
        snippet = ast.get_source_segment(text, node) or ""

        if name.endswith("RSA.generate") and node.args:
            bits = node.args[0].value if isinstance(node.args[0], ast.Constant) else None
            if isinstance(bits, int) and bits < 2048:
                hits.append({"file": path, "line": node.lineno, "algorithm": "RSA <2048",
                             "status": "WEAK", "snippet": snippet[:160]})
            continue

        if name == "Crypto.Cipher.AES.new":
            modes = [_resolve(_dotted_name(kw.value) or "", aliases) for kw in node.keywords] + \
                    [_resolve(_dotted_name(a) or "", aliases) for a in node.args]
            if any(m.endswith("MODE_ECB") for m in modes):
                hits.append({"file": path, "line": node.lineno, "algorithm": "ECB mode",
                             "status": "WEAK", "snippet": snippet[:160]})
            elif any(m.endswith("MODE_GCM") for m in modes):
                hits.append({"file": path, "line": node.lineno, "algorithm": "AES-GCM",
                             "status": "SAFE", "snippet": snippet[:160]})
            continue

        if short in ("decode", "encode") and name.startswith("jwt."):
            algos = []
            for kw in node.keywords:
                if kw.arg == "algorithm" and _const_str(kw.value):
                    algos.append(_const_str(kw.value))
                elif kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    algos += [s for s in (_const_str(e) for e in kw.value.elts) if s]
                elif kw.arg == "verify_signature" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    hits.append({"file": path, "line": node.lineno, "algorithm": "JWT alg=none accepted",
                                 "status": "WEAK", "snippet": snippet[:160]})
            for algo in algos:
                if algo.lower() == "none":
                    hits.append({"file": path, "line": node.lineno, "algorithm": "JWT alg=none accepted",
                                 "status": "WEAK", "snippet": snippet[:160]})
                elif re.match(r"(RS|ES|PS)(256|384|512)$", algo, re.IGNORECASE):
                    hits.append({"file": path, "line": node.lineno,
                                 "algorithm": "JWT RS/ES/PS256+ (asymmetric signing)", "status": "WEAK",
                                 "snippet": snippet[:160]})
                elif re.match(r"HS(256|384|512)$", algo, re.IGNORECASE):
                    hits.append({"file": path, "line": node.lineno,
                                 "algorithm": "JWT HS256+ (symmetric signing)", "status": "OK",
                                 "snippet": snippet[:160]})
            continue

        if name.endswith(".AESGCM") or short == "AESGCM":
            hits.append({"file": path, "line": node.lineno, "algorithm": "AES-GCM",
                         "status": "SAFE", "snippet": snippet[:160]})
            continue
        if name.endswith("X25519PrivateKey.generate") or name.endswith("X25519PublicKey.from_public_bytes"):
            hits.append({"file": path, "line": node.lineno, "algorithm": "X25519",
                         "status": "SAFE_CLASSICAL", "snippet": snippet[:160]})
            continue
        if name.endswith("Ed25519PrivateKey.generate") or name.endswith("Ed25519PublicKey.from_public_bytes"):
            hits.append({"file": path, "line": node.lineno, "algorithm": "Ed25519",
                         "status": "SAFE_CLASSICAL", "snippet": snippet[:160]})
            continue

        rule = PYTHON_CALL_RULES.get(name)
        if rule and rule[0]:
            hits.append({"file": path, "line": node.lineno, "algorithm": rule[0],
                         "status": rule[1], "snippet": snippet[:160]})
    return hits


def scan_code_crypto(task):
    root = task.target
    hits, key_refs, files_scanned = [], [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if not name.endswith(CODE_EXTENSIONS):
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                text = open(path, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            files_scanned += 1
            if EMBEDDED_KEY_PATTERN.search(text):
                lineno = next((i for i, l in enumerate(text.splitlines(), 1)
                                if EMBEDDED_KEY_PATTERN.search(l)), 1)
                key_refs.append({"file": path, "line": lineno, "kind": "embedded_key"})

            ast_hits = _ast_scan_python(path, text) if name.endswith(".py") else None
            if ast_hits is not None:
                hits.extend(ast_hits)
            for lineno, line in enumerate(text.splitlines(), 1):
                if ast_hits is None:
                    for label, regex, status in _COMPILED_RULES:
                        if regex.search(line):
                            hits.append({"file": path, "line": lineno, "algorithm": label,
                                         "status": status, "snippet": line.strip()[:160]})
                m = KEY_PATH_REFERENCE_PATTERN.search(line)
                if m:
                    key_refs.append({"file": path, "line": lineno, "kind": "path_reference",
                                      "referenced_path": m.group(1)})
    return Finding(task, ok=True, data={"root": root, "files_scanned": files_scanned,
                                         "hits": hits, "key_references": key_refs})


# ---- scan_vault: key-vault/KMS inventory via HashiCorp Vault's HTTP API --
#
# Auto-discovers every secrets-engine mount (not just one named transit
# mount) and scans each according to its type -- a real enterprise Vault
# rarely has just one. Three mount types are handled:
#   transit  -- managed encryption/signing keys (as before)
#   pki      -- the internal CA itself: is the trust anchor classical or PQ?
#   kv       -- not a key engine at all, but routinely used to stash raw
#               key material as a plaintext secret; flagged separately from
#               a "real" key because it's a process failure, not a key-type
#               choice: this material should never have been in a KV store.

VAULT_KEY_STATUS = {
    "aes256-gcm96": "OK", "aes128-gcm96": "REVIEW",
    "rsa-2048": "WEAK", "rsa-3072": "WEAK", "rsa-4096": "WEAK",
    "ecdsa-p256": "WEAK", "ecdsa-p384": "WEAK", "ecdsa-p521": "WEAK",
    "ed25519": "WEAK",
}
SKIP_MOUNT_TYPES = {"system", "identity", "cubbyhole", "agent_registry", "token"}
PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def _vault_get(base_url, token, path):
    req = urllib.request.Request(f"{base_url}{path}", headers={"X-Vault-Token": token})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read()


def _vault_api(base_url, token, path):
    body = _vault_get(base_url, token, path)
    return json.loads(body) if body else {}


def _scan_transit_mount(base_url, token, mount):
    listing = _vault_api(base_url, token, f"/v1/{mount}/keys?list=true")
    keys = []
    for name in listing.get("data", {}).get("keys", []):
        try:
            detail = _vault_api(base_url, token, f"/v1/{mount}/keys/{name}")
        except Exception as e:
            keys.append({"name": name, "error": str(e)})
            continue
        d = detail.get("data", {})
        key_type = d.get("type", "unknown")
        keys.append({
            "name": name, "type": key_type,
            "status": VAULT_KEY_STATUS.get(key_type, "UNKNOWN"),
            "versions": len(d.get("keys", {}) or {}),
        })
    return {"mount": mount, "type": "transit", "keys": keys}


def _scan_pki_mount(base_url, token, mount):
    ca_info = None
    try:
        ca_pem = _vault_get(base_url, token, f"/v1/{mount}/ca/pem").decode()
        if "BEGIN CERTIFICATE" in ca_pem:
            info = _cert_info_from_pem(ca_pem.encode())
            if info:
                ca_info = {"subject": info["subject"], "key": info["key"], "bits": info["bits"],
                           "signature": info["signature"]}
    except Exception:
        pass
    issued_count = 0
    try:
        certs = _vault_api(base_url, token, f"/v1/{mount}/certs?list=true")
        issued_count = len(certs.get("data", {}).get("keys", []))
    except Exception:
        pass
    return {"mount": mount, "type": "pki", "ca": ca_info, "issued_certificates": issued_count}


def _kv_list(base_url, token, mount, version, subpath=""):
    api_path = f"/v1/{mount}/metadata/{subpath}?list=true" if version == "2" else \
               f"/v1/{mount}/{subpath}?list=true"
    try:
        return _vault_api(base_url, token, api_path).get("data", {}).get("keys", [])
    except Exception:
        return []


def _kv_read(base_url, token, mount, version, path):
    api_path = f"/v1/{mount}/data/{path}" if version == "2" else f"/v1/{mount}/{path}"
    try:
        d = _vault_api(base_url, token, api_path).get("data", {})
        return d.get("data", d) if version == "2" else d
    except Exception:
        return {}


def _scan_kv_mount(base_url, token, mount, version, path=""):
    """Walks a KV mount looking for secret values that contain raw PEM
    private-key material -- a real risk distinct from any particular key
    *type*, since it means key material bypassed Vault's actual key-
    management engines (transit/pki) entirely.
    """
    findings = []
    for entry in _kv_list(base_url, token, mount, version, path):
        full = f"{path}{entry}"
        if entry.endswith("/"):
            findings += _scan_kv_mount(base_url, token, mount, version, full)
            continue
        data = _kv_read(base_url, token, mount, version, full)
        for field, value in data.items():
            if isinstance(value, str) and PRIVATE_KEY_PATTERN.search(value):
                findings.append({"path": full, "field": field})
    return findings


def scan_vault(task):
    base_url = task.params.get("url", task.target)
    token = task.params.get("token", os.environ.get("VAULT_TOKEN", ""))
    try:
        mounts = _vault_api(base_url, token, "/v1/sys/mounts")
    except Exception as e:
        return Finding(task, ok=False, error=str(e))
    mounts = {k: v for k, v in mounts.items() if isinstance(v, dict)}

    results = []
    for path, info in mounts.items():
        mtype = info.get("type")
        mount = path.rstrip("/")
        if mtype in SKIP_MOUNT_TYPES:
            continue
        try:
            if mtype == "transit":
                results.append(_scan_transit_mount(base_url, token, mount))
            elif mtype == "pki":
                results.append(_scan_pki_mount(base_url, token, mount))
            elif mtype == "kv":
                version = (info.get("options") or {}).get("version", "1")
                exposed = _scan_kv_mount(base_url, token, mount, version)
                if exposed:
                    results.append({"mount": mount, "type": "kv", "exposed_private_keys": exposed})
        except Exception as e:
            results.append({"mount": mount, "type": mtype, "error": str(e)})

    return Finding(task, ok=True, data={"url": base_url, "mounts": results})


# ---- scan_dependency_manifests: pinned crypto-library versions in manifests
#
# The code scanner (scan_code_crypto) looks at how crypto APIs are *called*;
# it has no view of which library version is actually pinned. A repo can
# call a modern API correctly and still ship with a years-old vulnerable
# version of the library implementing it underneath -- that's a supply-chain
# question, not a code-pattern one, so it needs its own pass over each
# ecosystem's manifest file.
#
# Versions below each threshold are ones with a real, published reason to
# flag them (a disclosed CVE, or the version predates that library's PQC
# support) -- not an arbitrary "latest is best" rule.
KNOWN_CRYPTO_LIBRARIES = {
    "python": {
        "cryptography": ("3.3.2", "CVE-2020-36242 and earlier PKCS7/CBC issues, fixed in 3.3.2"),
        "pyopenssl": ("19.1.0", "pre-19.1.0 wraps OpenSSL versions no longer receiving security fixes"),
        "pycrypto": ("0", "unmaintained since 2013, superseded by pycryptodome -- any pinned version is a finding"),
    },
    "npm": {
        "node-forge": ("1.3.0", "CVE-2022-24771 / CVE-2022-24772: signature verification and ASN.1 "
                                 "parsing bypass issues, fixed in 1.3.0"),
        "jsrsasign": ("10.5.25", "CVE-2021-33834 ECDSA signature forgery, fixed in 10.5.25"),
    },
    "java": {
        "bcprov-jdk15on": ("1.70", "pre-1.70 Bouncy Castle has no post-quantum primitives "
                                   "(ML-KEM/ML-DSA landed in 1.71+)"),
    },
    "go": {
        "golang.org/x/crypto": ("0.17.0", "pre-0.17.0 golang.org/x/crypto has no ML-KEM implementation"),
    },
}


def _version_tuple(v):
    return tuple(int(p) if p.isdigit() else 0 for p in re.findall(r"\d+", v)[:3]) or (0,)


def _check_known_version(ecosystem, name, version):
    entry = KNOWN_CRYPTO_LIBRARIES.get(ecosystem, {}).get(name.lower())
    if not entry:
        return None
    threshold, reason = entry
    if _version_tuple(version) < _version_tuple(threshold):
        return reason
    return None


def _scan_requirements_txt(path, findings):
    for line in open(path, errors="replace"):
        m = re.match(r"\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][0-9A-Za-z.+-]*)", line)
        if m and (reason := _check_known_version("python", m.group(1), m.group(2))):
            findings.append({"ecosystem": "python", "name": m.group(1), "version": m.group(2),
                              "manifest": path, "reason": reason})


def _scan_package_json(path, findings):
    try:
        data = json.load(open(path))
    except (json.JSONDecodeError, OSError):
        return
    for name, version in {**data.get("dependencies", {}), **data.get("devDependencies", {})}.items():
        version = version.lstrip("^~=> ")
        if (reason := _check_known_version("npm", name, version)):
            findings.append({"ecosystem": "npm", "name": name, "version": version,
                              "manifest": path, "reason": reason})


def _scan_pom_xml(path, findings):
    text = open(path, errors="replace").read()
    for m in re.finditer(r"<artifactId>([\w.-]+)</artifactId>\s*<version>([\w.-]+)</version>", text):
        if (reason := _check_known_version("java", m.group(1), m.group(2))):
            findings.append({"ecosystem": "java", "name": m.group(1), "version": m.group(2),
                              "manifest": path, "reason": reason})


def _scan_go_mod(path, findings):
    text = open(path, errors="replace").read()
    for m in re.finditer(r"([\w./-]+)\s+v(\d+\.\d+\.\d+)(?:-[\w.]+)?", text):
        if (reason := _check_known_version("go", m.group(1), m.group(2))):
            findings.append({"ecosystem": "go", "name": m.group(1), "version": m.group(2),
                              "manifest": path, "reason": reason})


MANIFEST_SCANNERS = {
    "requirements.txt": _scan_requirements_txt,
    "package.json": _scan_package_json,
    "pom.xml": _scan_pom_xml,
    "go.mod": _scan_go_mod,
}


def scan_dependency_manifests(task):
    root = task.target
    findings = []
    manifests_seen = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            scanner = MANIFEST_SCANNERS.get(name)
            if scanner:
                path = os.path.join(dirpath, name)
                manifests_seen.append(path)
                scanner(path, findings)
    return Finding(task, ok=True, data={"root": root, "manifests_seen": manifests_seen,
                                        "outdated_libraries": findings})


# ---- scan_installed_crypto_libs: what's actually linked on this host -------
#
# A supply-chain manifest says what a repo *declares*; it doesn't say what's
# actually installed and linked at runtime, which can drift from the
# manifest (a container built from a stale base image, a package held back
# by a conflicting dependency). This checks the real, currently-installed
# OpenSSL and the OS package manager's view of libssl -- genuinely read from
# this host, not inferred from a file.
OPENSSL_EOL_THRESHOLD = ("1.1.1", "OpenSSL 1.1.1 reached end-of-life in September 2023; "
                                   "no further security patches")


def scan_installed_crypto_libs(task):
    host = task.target or "localhost"
    libraries = []
    try:
        out = run(["openssl", "version"]).stdout.decode(errors="replace").strip()
        m = re.match(r"OpenSSL (\S+)", out)
        if m:
            version = m.group(1)
            weak = _version_tuple(version) < _version_tuple(OPENSSL_EOL_THRESHOLD[0])
            libraries.append({"name": "openssl", "version": version, "source": "openssl CLI",
                               "weak": weak, "reason": OPENSSL_EOL_THRESHOLD[1] if weak else None})
    except Exception:
        pass
    try:
        dpkg = run(["dpkg-query", "-W", "-f=${Package} ${Version}\\n"]).stdout.decode(errors="replace")
        for line in dpkg.splitlines():
            if not line.lower().startswith("libssl"):
                continue
            pkg, _, version = line.partition(" ")
            libraries.append({"name": pkg, "version": version, "source": "dpkg", "weak": False, "reason": None})
    except Exception:
        pass
    return Finding(task, ok=True, data={"host": host, "libraries": libraries})


# ---- scan_pcap: passive discovery from captured traffic --------------------
#
# Every other network surface here is an active probe: it dials the target
# and watches the handshake happen. A passive capture sees what's already on
# the wire with no connection of its own -- the only option on a network
# segment active probing isn't permitted on, and pqwatch/cbom.py already
# has the full TLS/SSH capture-file parser this project needs (`read_tls`/
# `read_ssh`); this just exposes it as a discovery-agent target instead of
# writing a second parser.
def scan_pcap(task):
    paths = [p for p in task.target.split(",") if p]
    pqwatch_dir = os.path.join(os.path.dirname(__file__), "pqwatch")
    sys.path.insert(0, pqwatch_dir)
    import cbom  # noqa: E402

    inv = cbom.Inventory()
    for p in paths:
        inv.read_tls(p)
        inv.read_ssh(p)
    if not inv.endpoints:
        return Finding(task, ok=True, data={"paths": paths, "rows": [], "components": [], "dependencies": []})
    bom = inv.cyclonedx()
    return Finding(task, ok=True, data={"paths": paths, "rows": inv.rows(),
                                         "components": bom["components"], "dependencies": bom["dependencies"]})


DISPATCH_EXTRA = {
    "scan_filesystem_certs": scan_filesystem_certs,
    "scan_remote_filesystem": scan_remote_filesystem,
    "scan_code_crypto": scan_code_crypto,
    "scan_vault": scan_vault,
    "scan_dependency_manifests": scan_dependency_manifests,
    "scan_installed_crypto_libs": scan_installed_crypto_libs,
    "scan_pcap": scan_pcap,
}

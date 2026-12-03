"""Workers: each executes one task type by shelling out to an already-installed
recon tool and returns a structured Finding. These are the "worker agents"
in the planner/worker pattern -- deliberately limited to fingerprinting,
nothing offensive.
"""
import json
import re
import subprocess

from tasks import Finding
from workers_extra import DISPATCH_EXTRA

TIMEOUT = 30


def run(cmd, timeout=TIMEOUT):
    # stdin=DEVNULL matters: openssl s_client with no -brief/-quiet reads
    # stdin for an interactive session by default. Under a real terminal
    # (including one being recorded) that blocks until the timeout instead
    # of returning immediately, silently degrading every finding.
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


# ---- discover: what ports/services are open on a host ----------------------

def discover(task):
    host = task.target
    try:
        proc = run(["nmap", "-Pn", "-sT", "--top-ports", "100", "-oG", "-", host], timeout=60)
    except Exception as e:
        return Finding(task, ok=False, error=str(e))
    ports = []
    for line in proc.stdout.splitlines():
        if not line.startswith("Host:"):
            continue
        m = re.search(r"Ports: (.+?)(?:\tOS:|\tUptime:|\tIgnored|\t\s*$|$)", line)
        if not m:
            continue
        for entry in m.group(1).split(","):
            fields = entry.strip().split("/")
            if len(fields) >= 5 and fields[1] == "open":
                ports.append({"port": int(fields[0]), "proto": fields[2], "service": fields[4]})
    return Finding(task, ok=True, data={"host": host, "ports": ports})


# ---- fingerprint_tls: cipher suites, key exchange groups, certificate ------

def fingerprint_tls(task):
    host, _, port = task.target.rpartition(":")
    findings = {"host": host, "port": int(port), "sessions": [], "cert_der_hex": None}
    try:
        enum = run(["nmap", "-Pn", "-p", port, "--script", "ssl-enum-ciphers", host], timeout=60)
    except Exception as e:
        return Finding(task, ok=False, error=str(e))

    version = None
    for line in enum.stdout.splitlines():
        line = line.strip().lstrip("|_").strip()
        m = re.match(r"(TLSv1\.\d|SSLv3)\:", line)
        if m:
            version = m.group(1).replace("TLSv", "")
            continue
        if version and line.startswith("TLS_"):
            cipher = line.split()[0]
            findings["sessions"].append({"version": version, "cipher": cipher})

    # Certificate + negotiated group via a live handshake (openssl sees what's
    # actually offered/selected, including hybrid PQ groups like X25519MLKEM768).
    try:
        hs = run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
                  "-showcerts"], timeout=15)
        out = hs.stdout + hs.stderr
    except Exception:
        out = ""
    group_m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if group_m:
        findings["negotiated_group"] = group_m.group(1)
    else:
        # TLS <= 1.2 doesn't print a "Negotiated group" line, but the
        # ephemeral key openssl used is visible, which pins the actual
        # (classical) key-exchange group the handshake chose.
        temp_m = re.search(r"Peer Temp Key:\s*(ECDH|DH|X25519|X448),\s*(\S+?),?\s", out)
        handshake_completed = "-----BEGIN CERTIFICATE-----" in out
        if temp_m:
            kind, curve = temp_m.groups()
            findings["negotiated_group"] = f"ecdh-{curve}" if kind == "ECDH" else \
                "diffie-hellman" if kind == "DH" else kind.lower()
        elif handshake_completed:
            # No ephemeral key and the handshake still completed: for TLS
            # <=1.2 that only happens with static RSA key transport. Can't
            # key off the cipher *name* here -- openssl prints its short
            # name (e.g. "AES128-SHA"), which doesn't contain "RSA" even
            # when the cipher's key exchange is plain RSA.
            findings["negotiated_group"] = "RSA key transport"
    cert_m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if cert_m:
        der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=cert_m.group().encode(),
                              capture_output=True).stdout
        findings["cert_der_hex"] = der.hex()

    return Finding(task, ok=True, data=findings)


# ---- fingerprint_starttls: opportunistic TLS (and its absence) ------------
#
# Direct TLS probing misses any service that starts a connection in plaintext
# and upgrades mid-stream -- SMTP submission, IMAP, LDAP and others all do
# this routinely. Just as important as fingerprinting the TLS when it's
# there: if `-starttls` never gets a certificate back, the service is
# genuinely speaking plaintext with no opportunistic upgrade offered at all,
# which is its own finding, not a silent miss.
STARTTLS_PROTOS = {"smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "mysql", "postgres"}


def fingerprint_starttls(task):
    proto, _, hostport = task.target.partition(":")
    host, _, port = hostport.rpartition(":")
    if proto not in STARTTLS_PROTOS:
        return Finding(task, ok=False, error=f"unsupported STARTTLS protocol: {proto}")

    findings = {"host": host, "port": int(port), "protocol": proto, "sessions": [], "cert_der_hex": None}
    try:
        hs = run(["openssl", "s_client", "-connect", f"{host}:{port}", "-starttls", proto,
                  "-servername", host, "-showcerts"], timeout=15)
        out = hs.stdout + hs.stderr
    except Exception as e:
        return Finding(task, ok=False, error=str(e))

    cert_m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not cert_m:
        # No certificate came back at all: either STARTTLS isn't offered, or
        # the upgrade failed. Either way, this endpoint is reachable in
        # plaintext and nothing encrypts it -- report that plainly instead
        # of returning an empty/ambiguous result.
        findings["plaintext_only"] = True
        return Finding(task, ok=True, data=findings)

    group_m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if group_m:
        findings["negotiated_group"] = group_m.group(1)
    else:
        temp_m = re.search(r"Peer Temp Key:\s*(ECDH|DH|X25519|X448),\s*(\S+?),?\s", out)
        if temp_m:
            kind, curve = temp_m.groups()
            findings["negotiated_group"] = f"ecdh-{curve}" if kind == "ECDH" else \
                "diffie-hellman" if kind == "DH" else kind.lower()
        else:
            findings["negotiated_group"] = "RSA key transport"
    cipher_m = re.search(r"Cipher\s*:\s*(\S+)", out)
    if cipher_m:
        version_m = re.search(r"Protocol\s*:\s*(\S+)", out)
        findings["sessions"].append({"version": (version_m.group(1) if version_m else "unknown")
                                     .replace("TLSv", ""), "cipher": cipher_m.group(1)})
    der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=cert_m.group().encode(),
                          capture_output=True).stdout
    findings["cert_der_hex"] = der.hex()
    return Finding(task, ok=True, data=findings)


# ---- fingerprint_ssh: host key + kex/cipher algorithms ---------------------

def fingerprint_ssh(task):
    host, _, port = task.target.rpartition(":")
    try:
        # -sV is required: ssh2-enum-algos only fires once nmap has identified
        # the service as ssh, which it won't do on a non-standard port by
        # port number alone.
        algos = run(["nmap", "-Pn", "-sV", "-p", port, "--script", "ssh2-enum-algos", host], timeout=60)
        keyscan = run(["ssh-keyscan", "-p", port, host], timeout=15)
    except Exception as e:
        return Finding(task, ok=False, error=str(e))

    cleaned = "\n".join(l.lstrip("|_").strip() for l in algos.stdout.splitlines())

    def section(label):
        m = re.search(rf"{label}: \((\d+)\)\n((?:(?!\w+: \().+\n)+)", cleaned)
        return [l.strip() for l in m.group(2).splitlines()] if m else []

    data = {
        "host": host, "port": int(port),
        "kex_algorithms": section("kex_algorithms"),
        "server_host_key_algorithms": section("server_host_key_algorithms"),
        "encryption_algorithms": section("encryption_algorithms"),
        "host_keys": [l.strip() for l in keyscan.stdout.splitlines() if l.strip()],
    }
    return Finding(task, ok=True, data=data)


DISPATCH = {
    "discover": discover,
    "fingerprint_tls": fingerprint_tls,
    "fingerprint_ssh": fingerprint_ssh,
    "fingerprint_starttls": fingerprint_starttls,
    **DISPATCH_EXTRA,
}


def run_task(task):
    handler = DISPATCH.get(task.type)
    if not handler:
        return Finding(task, ok=False, error=f"no worker for task type {task.type}")
    try:
        return handler(task)
    except subprocess.TimeoutExpired:
        return Finding(task, ok=False, error="timeout")
    except Exception as e:
        return Finding(task, ok=False, error=str(e))

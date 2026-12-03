#!/usr/bin/env python3
"""Check the planner/worker harness against servers with a known cryptographic
setup, loopback only. Mirrors pqwatch/test_lab.py and test_cbom.py: spin up
servers with a known configuration, run the real tools against them, and
check the output matches what that configuration should produce.

Three groups:
  1. planner fan-out logic, on synthetic discovery data (no network)
  2. fingerprint_tls / fingerprint_ssh workers against real local servers
  3. the aggregated CBOM priorities for those same servers
"""
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "pqwatch"))

from tasks import Task, Finding          # noqa: E402
from planner import Planner               # noqa: E402
from worker import fingerprint_tls, fingerprint_ssh, fingerprint_starttls, discover  # noqa: E402
from workers_extra import scan_pcap, scan_remote_filesystem  # noqa: E402
from aggregate import build_inventory, build_extra_components  # noqa: E402
from test_lab import free_port, wait_for as wait_tls   # pqwatch's test_lab  # noqa: E402
from test_cbom import ssh_stand_in         # pqwatch's test_cbom             # noqa: E402

sys.path.insert(0, os.path.join(HERE, "lab"))
from starttls_stand_in import starttls_smtp_stand_in, plaintext_smtp_stand_in  # noqa: E402


# ---- STARTTLS: opportunistic TLS, and its deliberate absence ----------------

def test_starttls():
    with tempfile.TemporaryDirectory(prefix="cryptoagent-starttls-") as tmp:
        key, crt = f"{tmp}/mail.key", f"{tmp}/mail.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-out", crt, "-days", "1", "-subj", "/CN=mail.corp.internal"],
                       check=True, capture_output=True)
        _l1, p1 = starttls_smtp_stand_in(crt, key)
        _l2, p2 = plaintext_smtp_stand_in()

        f1 = fingerprint_starttls(Task(type="fingerprint_starttls", target=f"smtp:127.0.0.1:{p1}"))
        check("STARTTLS-capable server: handshake completed, cert captured",
              f1.ok and f1.data.get("cert_der_hex") and not f1.data.get("plaintext_only"))

        f2 = fingerprint_starttls(Task(type="fingerprint_starttls", target=f"smtp:127.0.0.1:{p2}"))
        check("plaintext-only server: correctly flagged, not silently empty",
              f2.ok and f2.data.get("plaintext_only") is True)

        _components, _depends, rows = build_extra_components([f2])
        check("aggregated: plaintext service flagged HIGH, reason names the protocol",
              len(rows) == 1 and rows[0][1] == "HIGH" and "smtp" in rows[0][8])

        inv = build_inventory([f1])
        check("aggregated: STARTTLS-capable endpoint modeled in the inventory", len(inv.endpoints) == 1)

checks = {}


def check(name, ok):
    checks[name] = bool(ok)


# ---- 1. planner fan-out, no network needed ---------------------------------

def test_planner():
    p = Planner(["10.0.0.1"])
    discover_finding = Finding(
        task=Task(type="discover", target="10.0.0.1"), ok=True,
        data={"host": "10.0.0.1", "ports": [
            {"port": 22, "service": "ssh"},
            {"port": 443, "service": "https"},
            {"port": 8443, "service": "https-alt"},
            {"port": 25, "service": "smtp"},   # should not fan out
        ]})
    fanned = p.replan(discover_finding)
    types = sorted((t.type, t.target) for t in fanned)
    check("ssh port fans out to fingerprint_ssh", ("fingerprint_ssh", "10.0.0.1:22") in types)
    check("https ports fan out to fingerprint_tls", {("fingerprint_tls", "10.0.0.1:443"),
                                                      ("fingerprint_tls", "10.0.0.1:8443")} <= set(types))
    check("unrelated port (smtp) does not fan out", len(fanned) == 3)
    check("failed discovery does not fan out", p.replan(Finding(discover_finding.task, ok=False)) == [])


# ---- 2 & 3. real servers, real tools ----------------------------------------

# ---- passive discovery from a real captured handshake ----------------------

def test_pcap():
    with tempfile.TemporaryDirectory(prefix="cryptoagent-pcap-") as tmp:
        key, crt = f"{tmp}/k.key", f"{tmp}/k.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=pcap-test.lab"],
                       check=True, capture_output=True)
        port = free_port()
        pcap = f"{tmp}/lab.pcapng"
        srv = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", crt,
                                "-key", key, "-www", "-tls1_3", "-groups", "X25519MLKEM768"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tls(port)
            cap = subprocess.Popen(["dumpcap", "-q", "-i", "lo", "-f", f"tcp port {port}", "-w", pcap],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(1.5)
                subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}"],
                               input=b"", capture_output=True, timeout=10)
                time.sleep(0.5)
            finally:
                cap.terminate()
                cap.wait()
        finally:
            srv.terminate()
            srv.wait()

        finding = scan_pcap(Task(type="scan_pcap", target=pcap))
        check("scan_pcap ran against a real capture file without an active probe", finding.ok)
        check("passive capture correctly identified the hybrid-PQ key exchange from the wire",
              any(r[0] == "X25519MLKEM768" or "X25519MLKEM768" in r for r in finding.data["rows"]))
        check("passive capture under TLS 1.3 honestly reports it never saw the certificate "
              "(encrypted in the handshake, unlike an active probe with -showcerts)",
              any(r[1] == "REVIEW" and "certificate not identified" in r[8] for r in finding.data["rows"]))


# ---- remote filesystem scan over a real SSH connection ---------------------

def test_remote_filesystem():
    container = "cryptoagent-test-sshfleet"
    subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    with tempfile.TemporaryDirectory(prefix="cryptoagent-sshfleet-") as tmp:
        key = f"{tmp}/fleet_key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", key, "-q"], check=True)
        port = free_port()
        run_result = subprocess.run(
            ["docker", "run", "-d", "--name", container, "-p", f"{port}:2222",
             "-e", "PUID=1000", "-e", "PGID=1000", "-e", "PASSWORD_ACCESS=false",
             "-e", "USER_NAME=fleet", "linuxserver/openssh-server"],
            capture_output=True, timeout=60)
        check("SSH fleet-stand-in container started", run_result.returncode == 0)
        if run_result.returncode != 0:
            return
        try:
            for _ in range(20):
                if subprocess.run(["docker", "exec", container, "test", "-d", "/config/.ssh"],
                                  capture_output=True).returncode == 0:
                    break
                time.sleep(1)
            subprocess.run(["docker", "exec", container, "mkdir", "-p", "/config/.ssh"], capture_output=True)
            with open(f"{key}.pub", "rb") as f:
                pubkey = f.read()
            subprocess.run(["docker", "exec", "-i", container, "sh", "-c",
                            "cat >> /config/.ssh/authorized_keys"], input=pubkey, capture_output=True)
            subprocess.run(["docker", "exec", container, "chown", "-R", "fleet:fleet", "/config/.ssh"],
                           capture_output=True)
            subprocess.run(["docker", "exec", container, "chmod", "700", "/config/.ssh"], capture_output=True)
            subprocess.run(["docker", "exec", container, "chmod", "600", "/config/.ssh/authorized_keys"],
                           capture_output=True)

            remote_dir = "/tmp/remote-certs"
            os.environ["CRYPTOAGENT_SSH_KEY"] = key
            connected = False
            for _ in range(15):
                probe = subprocess.run(["ssh", "-p", str(port), "-i", key, "-o", "StrictHostKeyChecking=no",
                                        "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                                        f"fleet@127.0.0.1", "mkdir", "-p", remote_dir],
                                       capture_output=True, timeout=10)
                if probe.returncode == 0:
                    connected = True
                    break
                time.sleep(1)
            check("real SSH connection to the fleet-stand-in established", connected)
            if not connected:
                return

            lab_ssl = os.path.join(HERE, "lab", "filesystem", "etc", "ssl")
            subprocess.run(["scp", "-P", str(port), "-i", key, "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null", "-r", lab_ssl, f"fleet@127.0.0.1:{remote_dir}"],
                           capture_output=True, timeout=30)

            finding = scan_remote_filesystem(Task(type="scan_remote_filesystem",
                                                   target=f"fleet@127.0.0.1:{port}:{remote_dir}/ssl"))
            check("scan_remote_filesystem ran ok over a real SSH session", finding.ok)
            if finding.ok:
                paths = {c["path"] for c in finding.data["certs"]}
                check("found the legacy RSA-1024 cert on the remote host, same parser as local",
                      any("legacy-rsa1024.crt" in p for p in paths))
                check("remote-fetched RSA-1024 cert correctly classified weak",
                      any(c["bits"] == 1024 for c in finding.data["certs"]))
                _, _, rows = build_extra_components([finding])
                check("aggregated: remote finding reaches the same HIGH priority as a local one would",
                      any(r[1] == "HIGH" and "legacy-rsa1024.crt" in r[3] for r in rows))
        finally:
            os.environ.pop("CRYPTOAGENT_SSH_KEY", None)
            subprocess.run(["docker", "rm", "-f", container], capture_output=True)


def main():
    test_planner()
    test_starttls()
    test_pcap()
    test_remote_filesystem()

    procs = []
    with tempfile.TemporaryDirectory(prefix="cryptoagent-lab-") as tmp:
        def path(name):
            return os.path.join(tmp, name)

        def certificate(name, *key_options):
            subprocess.run(["openssl", "req", "-x509", *key_options, "-nodes", "-keyout", path(name + ".key"),
                            "-out", path(name + ".crt"), "-days", "1", "-subj", f"/CN={name}.lab"],
                           check=True, capture_output=True)

        certificate("ec", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
        certificate("rsa", "-newkey", "rsa:2048")
        servers = {
            "hybrid-ec": ("ec", ["-tls1_3", "-groups", "X25519MLKEM768"]),
            "legacy-rsa": ("rsa", ["-tls1_2", "-groups", "secp256r1"]),
        }
        ports = {}
        try:
            for name, (cert, opts) in servers.items():
                ports[name] = free_port()
                procs.append(subprocess.Popen(
                    ["openssl", "s_server", "-accept", f"127.0.0.1:{ports[name]}", "-cert", path(cert + ".crt"),
                     "-key", path(cert + ".key"), "-www", *opts],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            for name in servers:
                wait_tls(ports[name])

            ports["ssh-pq"] = ssh_stand_in("mlkem768x25519-sha256,curve25519-sha256")
            ports["ssh-old"] = ssh_stand_in("curve25519-sha256,diffie-hellman-group14-sha256")

            findings = []
            for name in servers:
                task = Task(type="fingerprint_tls", target=f"127.0.0.1:{ports[name]}")
                findings.append(fingerprint_tls(task))
            for name in ("ssh-pq", "ssh-old"):
                task = Task(type="fingerprint_ssh", target=f"127.0.0.1:{ports[name]}")
                findings.append(fingerprint_ssh(task))
        finally:
            for p in procs:
                p.terminate()
                p.wait()

    check("hybrid-ec worker found the PQ group", any(
        f.ok and f.data.get("negotiated_group") == "X25519MLKEM768" and f.task.target.endswith(str(ports["hybrid-ec"]))
        for f in findings))
    check("hybrid-ec worker captured a certificate", any(
        f.ok and f.data.get("cert_der_hex") and f.task.target.endswith(str(ports["hybrid-ec"])) for f in findings))
    check("legacy-rsa worker saw TLS 1.2 ciphers", any(
        f.ok and any(s["version"] == "1.2" for s in f.data.get("sessions", []))
        and f.task.target.endswith(str(ports["legacy-rsa"])) for f in findings))
    check("ssh-pq worker read the PQ kex algorithm", any(
        f.ok and "mlkem768x25519-sha256" in f.data.get("kex_algorithms", [])
        and f.task.target.endswith(str(ports["ssh-pq"])) for f in findings))
    check("ssh-old worker read only classical kex", any(
        f.ok and f.data.get("kex_algorithms") == ["curve25519-sha256", "diffie-hellman-group14-sha256"]
        and f.task.target.endswith(str(ports["ssh-old"])) for f in findings))

    # discover(): smoke test only (real open ports on this machine vary by
    # environment), just confirm it runs and returns the right shape.
    d = discover(Task(type="discover", target="127.0.0.1"))
    check("discover() runs and returns a ports list", d.ok and isinstance(d.data.get("ports"), list))

    inv = build_inventory(findings)
    bom = inv.cyclonedx()
    priority = {}
    for item in bom["components"]:
        if item["cryptoProperties"]["assetType"] == "protocol":
            port = int(item["evidence"]["occurrences"][0]["location"].rsplit(":", 1)[1])
            priority[port] = next(p["value"] for p in item["properties"] if p["name"] == "pqwatch:priority")
    check("aggregated CBOM: hybrid-ec is MEDIUM", priority.get(ports["hybrid-ec"]) == "MEDIUM")
    check("aggregated CBOM: legacy-rsa is HIGH", priority.get(ports["legacy-rsa"]) == "HIGH")
    check("aggregated CBOM: ssh-pq is MEDIUM", priority.get(ports["ssh-pq"]) == "MEDIUM")
    check("aggregated CBOM: ssh-old is HIGH", priority.get(ports["ssh-old"]) == "HIGH")
    check("CBOM is valid JSON (round-trips)", json.loads(json.dumps(bom)) == bom)

    print("\ncrypto-discovery-agent lab results")
    for name, ok in checks.items():
        print(f"  {'pass' if ok else 'FAIL'}  {name}")
    print(f"{sum(checks.values())}/{len(checks)} passed")
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Check cbom.py on loopback against servers with a known cryptographic setup.

SSH uses a stand-in server that sends only a banner and its algorithm list, which is
all the inventory reads, so no SSH server needs to be installed.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from test_lab import free_port, wait_for

HERE = os.path.dirname(os.path.abspath(__file__))


def kexinit(kex):
    lists = [kex, "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
             "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    payload = bytes([20]) + os.urandom(16)
    for value in lists:
        payload += struct.pack(">I", len(value)) + value.encode()
    payload += bytes(5)
    padding = 8 - (len(payload) + 5) % 8
    padding += 8 if padding < 4 else 0
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)


def ssh_stand_in(kex):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(3)
                try:
                    conn.sendall(b"SSH-2.0-stand_in\r\n")
                    conn.recv(256)
                    conn.sendall(kexinit(kex))
                    while conn.recv(4096):
                        pass
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def main():
    procs = []
    with tempfile.TemporaryDirectory(prefix="pqwatch-cbomlab-") as tmp:
        def path(name):
            return os.path.join(tmp, name)

        def certificate(name, *key_options):
            subprocess.run(["openssl", "req", "-x509", *key_options, "-nodes", "-keyout", path(name + ".key"),
                            "-out", path(name + ".crt"), "-days", "1", "-subj", f"/CN={name}.lab"],
                           check=True, capture_output=True)

        certificate("ec", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
        certificate("rsa", "-newkey", "rsa:2048")
        certificate("mldsa", "-newkey", "mldsa65")
        servers = {
            "hybrid-ec": ("ec", ["-tls1_3", "-groups", "X25519MLKEM768"]),
            "legacy-rsa": ("rsa", ["-tls1_2", "-groups", "secp256r1"]),
            "full-pq": ("mldsa", ["-tls1_3", "-groups", "X25519MLKEM768"]),
        }
        try:
            ports = {}
            for name, (cert, opts) in servers.items():
                ports[name] = free_port()
                procs.append(subprocess.Popen(
                    ["openssl", "s_server", "-accept", f"127.0.0.1:{ports[name]}", "-cert", path(cert + ".crt"),
                     "-key", path(cert + ".key"), "-www", *opts],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            for port in ports.values():
                wait_for(port)
            ports["ssh-pq"] = ssh_stand_in("mlkem768x25519-sha256,curve25519-sha256")
            ports["ssh-old"] = ssh_stand_in("curve25519-sha256,diffie-hellman-group14-sha256")
            bpf = " or ".join(f"tcp port {p}" for p in ports.values())
            capture = subprocess.Popen(["dumpcap", "-q", "-i", "lo", "-f", bpf, "-w", path("lab.pcapng")],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(capture)
            time.sleep(1.5)
            for name in servers:
                subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{ports[name]}",
                                "-servername", f"{name}.lab"], input=b"", capture_output=True, timeout=15)
            for name in ("ssh-pq", "ssh-old"):
                subprocess.run(["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3",
                                "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentityAgent=none",
                                "-p", str(ports[name]), "lab@127.0.0.1", "true"],
                               capture_output=True, timeout=15)
            time.sleep(1.5)
            capture.terminate()
            capture.wait()
            subprocess.run([sys.executable, "-B", os.path.join(HERE, "cbom.py"), "-r", path("lab.pcapng"),
                            "--probe", "-o", path("cbom.json")], check=True)
            with open(path("cbom.json")) as f:
                bom = json.load(f)
        finally:
            for p in procs:
                p.terminate()
                p.wait()

    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            json.dump(bom, f, indent=2)

    priority = {}
    for item in bom["components"]:
        if item["cryptoProperties"]["assetType"] == "protocol":
            port = int(item["evidence"]["occurrences"][0]["location"].rsplit(":", 1)[1])
            priority[port] = next(p["value"] for p in item["properties"] if p["name"] == "pqwatch:priority")
    expected = {"hybrid-ec": "MEDIUM", "legacy-rsa": "HIGH", "full-pq": "OK", "ssh-pq": "MEDIUM",
                "ssh-old": "HIGH"}
    refs = {c["bom-ref"] for c in bom["components"]}
    checks = {f"{name} is {want}": priority.get(ports[name]) == want for name, want in expected.items()}
    checks["three certificates"] = sum(r.startswith("certificate:") for r in refs) == 3
    checks["ML-DSA-65 recorded"] = any(r.endswith(":ML-DSA-65") for r in refs)
    checks["every dependency resolves"] = all(
        d["ref"] in refs and set(d["dependsOn"]) <= refs for d in bom["dependencies"])
    print("\nCBOM lab results")
    for name, ok in checks.items():
        print(f"  {'pass' if ok else 'FAIL'}  {name}")
    print(f"{sum(checks.values())}/{len(checks)} passed")
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()

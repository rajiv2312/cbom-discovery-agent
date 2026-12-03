#!/usr/bin/env python3
"""Check pqwatch against handshakes with known answers, using only loopback traffic.

Starts openssl test servers, captures the connections, runs pqwatch on the capture
and compares each verdict with what the configuration should produce.
"""
import csv
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BOTH = "X25519MLKEM768:X25519"
SERVERS = {
    "hybrid": ["-tls1_3", "-groups", BOTH],
    "classic": ["-tls1_3", "-groups", "X25519"],
    "tls12": ["-tls1_2", "-groups", "X25519"],
    "pqonly": ["-tls1_3", "-groups", "X25519MLKEM768"],
    "p256": ["-tls1_3", "-groups", "SecP256r1MLKEM768"],
    "pure": ["-tls1_3", "-groups", "MLKEM768"],
}
# name: (server, client options, verdict, group, reason)
CASES = {
    "hybrid": ("hybrid", [], "PQ-HYBRID", "X25519MLKEM768", "negotiated"),
    "old-client": ("hybrid", ["-groups", "X25519"], "CLASSICAL", "x25519", "client offered no PQ group"),
    "old-server": ("classic", [], "CLASSICAL", "x25519", "server chose classical despite PQ offer"),
    "tls12-server": ("tls12", [], "CLASSICAL", "x25519", "server chose a pre-1.3 version"),
    "retry": ("pqonly", ["-groups", "*X25519:X25519MLKEM768"], "PQ-HYBRID", "X25519MLKEM768",
              "after HelloRetryRequest"),
    "p256-hybrid": ("p256", ["-groups", "SecP256r1MLKEM768"], "PQ-HYBRID", "SecP256r1MLKEM768", "negotiated"),
    "pure-mlkem": ("pure", ["-groups", "MLKEM768"], "PQ", "MLKEM768", "negotiated"),
    "rejected": ("pqonly", ["-groups", "X25519"], "NO-ANSWER", "-",
                 "no ServerHello seen; client offered no PQ group"),
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port):
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.1)
    sys.exit(f"test server on port {port} did not start")


def main():
    procs = []
    with tempfile.TemporaryDirectory(prefix="pqwatch-lab-") as tmp:
        key, cert = os.path.join(tmp, "key.pem"), os.path.join(tmp, "cert.pem")
        pcap, report = os.path.join(tmp, "lab.pcapng"), os.path.join(tmp, "report.csv")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=lab"],
                       check=True, capture_output=True)
        try:
            ports = {}
            for name, opts in SERVERS.items():
                ports[name] = free_port()
                procs.append(subprocess.Popen(
                    ["openssl", "s_server", "-accept", f"127.0.0.1:{ports[name]}", "-cert", cert,
                     "-key", key, "-www", *opts], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            for port in ports.values():
                wait_for(port)
            bpf = " or ".join(f"tcp port {p}" for p in ports.values())
            capture = subprocess.Popen(["dumpcap", "-q", "-i", "lo", "-f", bpf, "-w", pcap],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(capture)
            time.sleep(1.5)
            for name, (server, opts, *_) in CASES.items():
                subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{ports[server]}",
                                "-servername", f"{name}.lab", *opts],
                               input=b"", capture_output=True, timeout=15)
            time.sleep(1.5)
            capture.terminate()
            capture.wait()
            subprocess.run([sys.executable, os.path.join(HERE, "pqwatch.py"), "-r", pcap, "--csv", report],
                           check=True)
            with open(report, newline="") as f:
                got = {row["server_name"]: row for row in csv.DictReader(f)}
        finally:
            for p in procs:
                p.terminate()
                p.wait()

    print("\nLab results")
    failures = 0
    for name, (_, _, *expected) in CASES.items():
        row = got.get(f"{name}.lab")
        actual = [row["verdict"], row["group"], row["reason"]] if row else ["missing"]
        ok = actual == expected
        failures += not ok
        print(f"  {'pass' if ok else 'FAIL'}  {name}" + ("" if ok else f": expected {expected}, got {actual}"))
    print(f"{len(CASES) - failures}/{len(CASES)} passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()

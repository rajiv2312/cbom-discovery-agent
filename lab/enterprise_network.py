#!/usr/bin/env python3
"""Stands up a small but realistic enterprise network topology on loopback,
all real openssl s_server/sshd-shaped endpoints, no mocks: a DMZ edge
gateway, an internal load balancer, a database tier, a legacy mainframe
bridge, a message broker, and two SSH bastions (one modernized, one not).

Prints the target list for orchestrator.py, then blocks until Ctrl-C and
tears everything down. Reuses the same certificate/ssh-stand-in patterns as
pqwatch/test_cbom.py and test_agent_lab.py -- this is the same lab tooling,
just wired up as a persistent demo environment instead of a pytest fixture.
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "pqwatch"))
from test_cbom import kexinit  # noqa: E402 -- builds a minimal SSH KEXINIT packet


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def ssh_stand_in(kex):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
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
    return listener, listener.getsockname()[1]


def main():
    tmp = tempfile.mkdtemp(prefix="pqc-enterprise-lab-")
    procs, listeners = [], []

    def path(name):
        return os.path.join(tmp, name)

    def certificate(name, *key_options, cn=None):
        subprocess.run(["openssl", "req", "-x509", *key_options, "-nodes", "-keyout", path(name + ".key"),
                        "-out", path(name + ".crt"), "-days", "1", "-subj", f"/CN={cn or name}"],
                       check=True, capture_output=True)

    print("Provisioning certificates for each tier ...", file=sys.stderr)
    certificate("edge-rsa", "-newkey", "rsa:2048", "-sha256", cn="edge-gateway.corp.internal")
    certificate("modern-mldsa", "-newkey", "mldsa65", cn="checkout-service.corp.internal")
    certificate("lb-ecdsa", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-sha256",
                cn="internal-lb.corp.internal")
    certificate("db-rsa", "-newkey", "rsa:2048", "-sha256", cn="orders-db.corp.internal")
    certificate("mainframe-rsa1024", "-newkey", "rsa:1024", "-sha1", cn="mainframe-bridge.corp.internal")
    certificate("broker-rsa", "-newkey", "rsa:2048", "-sha256", cn="order-events-broker.corp.internal")

    # 8443/8080 are nmap-top-100 *and* unprivileged, so `discover` finds them
    # with a plain port scan, same as a real TLS service on a recognizable
    # port. The classic well-known TLS ports (443, 587, 993, 995, ...) need
    # root to bind directly, which this lab doesn't have or want -- so those
    # tiers are targeted directly via tls:, standing in for services already
    # known from a CMDB/asset inventory rather than rediscovered from scratch.
    discovered_tiers = {
        # name: (cert base name, port, extra openssl s_server flags)
        "edge-gateway (DMZ)": ("edge-rsa", 8443, ["-tls1_3", "-groups", "X25519MLKEM768"]),
        "internal-lb":        ("lb-ecdsa", 8080, ["-tls1_3", "-groups", "X25519"]),
    }
    direct_tiers = {
        "checkout-service (fully migrated)": ("modern-mldsa", ["-tls1_3", "-groups", "X25519MLKEM768"]),
        "orders-db":                 ("db-rsa", ["-tls1_2", "-groups", "secp256r1"]),
        # 3DES/RC4 aren't just discouraged on this OpenSSL build (3.5) --
        # they're not compiled in at all, and a 1024-bit RSA cert is
        # rejected outright at the default security level. @SECLEVEL=0
        # drops both restrictions, the same way a real admin has to when
        # standing up anything that talks to equipment this old.
        "mainframe-bridge (legacy)": ("mainframe-rsa1024",
                                      ["-tls1_2", "-cipher", "AES128-SHA:@SECLEVEL=0"]),
        "order-events-broker":       ("broker-rsa", ["-tls1_2", "-cipher", "AES128-SHA"]),
    }

    print("Starting TLS endpoints discoverable via port scan ...", file=sys.stderr)
    targets = {}
    for label, (cert, port, opts) in discovered_tiers.items():
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", path(cert + ".crt"),
             "-key", path(cert + ".key"), "-www", *opts],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        targets[label] = f"127.0.0.1:{port}"

    print("Starting TLS endpoints targeted directly (standing in for CMDB-known services) ...", file=sys.stderr)
    for label, (cert, opts) in direct_tiers.items():
        port = free_port()
        procs.append(subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", path(cert + ".crt"),
             "-key", path(cert + ".key"), "-www", *opts],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        targets[label] = f"tls:127.0.0.1:{port}"
    time.sleep(1.5)

    # SSH bastions: port 22 needs root, and any other free port falls
    # outside nmap's default top-100, so these are targeted directly via
    # the ssh: prefix instead of going through discover() -- the same
    # shortcut you'd take if a CMDB already told you these are SSH hosts.
    print("Starting SSH bastions (targeted directly via ssh:, skipping port discovery) ...", file=sys.stderr)
    l1, p1 = ssh_stand_in("mlkem768x25519-sha256,curve25519-sha256")
    l2, p2 = ssh_stand_in("curve25519-sha256,diffie-hellman-group14-sha256")
    listeners += [l1, l2]
    targets["ssh-bastion-modern"] = f"ssh:127.0.0.1:{p1}"
    targets["ssh-bastion-legacy"] = f"ssh:127.0.0.1:{p2}"

    print("\n" + "=" * 72, file=sys.stderr)
    print("Enterprise lab is up. Target list for orchestrator.py:\n", file=sys.stderr)
    for label, target in targets.items():
        print(f"  {target:<22} {label}", file=sys.stderr)
    print("\nRun:\n  ./orchestrator.py \\\n    " +
          " \\\n    ".join(t for t in targets.values()), file=sys.stderr)
    print("=" * 72 + "\nCtrl-C to tear down.\n", file=sys.stderr)

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        print("Tearing down ...", file=sys.stderr)
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait()
        for l in listeners:
            l.close()


if __name__ == "__main__":
    main()

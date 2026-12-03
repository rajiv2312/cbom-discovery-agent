#!/usr/bin/env python3
"""cbom: build a CycloneDX 1.6 cryptographic bill of materials from network traffic.

Passive: TLS and QUIC handshakes, TLS 1.2 (and older) certificates, SSH algorithm
negotiation. Optional --probe connects to discovered private-address TLS servers to
fetch the certificates that TLS 1.3 encrypts on the wire.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid

import pqwatch

SSH_PQ_KEX = ("mlkem768x25519", "mlkem768nistp256", "mlkem1024nistp384", "sntrup761x25519")
SSH_FIELDS = ["tcp.stream", "ip.src", "ipv6.src", "tcp.srcport", "ip.dst", "ipv6.dst", "tcp.dstport",
              "ssh.kex_algorithms", "ssh.server_host_key_algorithms",
              "ssh.encryption_algorithms_client_to_server"]
SAFE, WEAK, UNKNOWN = "quantum-resistant", "quantum-vulnerable", "unknown"
ML_KEM_LEVEL = {"512": 1, "768": 3, "1024": 5}


def printable(text):
    return "".join(c if c.isprintable() else "?" for c in text)[:300]


def tshark(path, display_filter, fields):
    cmd = ["tshark", "-n", "-r", path, "-Y", display_filter, "-T", "fields",
           "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for field in fields:
        cmd += ["-e", field]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        values = line.split("\t")
        if len(values) == len(fields):
            yield dict(zip(fields, values))


def cipher_names():
    out = subprocess.run(["tshark", "-G", "values"], capture_output=True, text=True, check=True).stdout
    names = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 4 and parts[1] == "tls.handshake.ciphersuite":
            names[int(parts[2], 0)] = parts[3]
    return names


def signature_status(name):
    low = name.lower().replace("-", "")
    if low.startswith(("mldsa", "slhdsa", "sshmldsa", "sshslhdsa")):
        return SAFE
    if any(k in low for k in ("rsa", "ecdsa", "ed25519", "ed448", "dsa", "sshdss")):
        return WEAK
    return UNKNOWN


def kex_status(name):
    if "MLKEM" in name.upper().replace("-", "") or "Kyber" in name or name.startswith(SSH_PQ_KEX):
        return SAFE
    if name.startswith(("x25519", "x448", "secp", "ffdhe", "curve25519", "curve448", "ecdh-",
                        "diffie-hellman", "RSA key transport")):
        return WEAK
    return UNKNOWN


class Inventory:
    def __init__(self):
        self.endpoints = {}
        self.certs = {}
        self.unanswered = 0

    def endpoint(self, protocol, address, port):
        return self.endpoints.setdefault((protocol, address, int(port)), {
            "names": set(), "clients": set(), "sessions": set(), "certs": set()})

    # ---- discovery ---------------------------------------------------------

    def read_tls(self, path):
        records = []
        tracker = pqwatch.Tracker(records.append, live=False)
        for row in tshark(path, "tls.handshake.type in {1, 2, 12, 14}", pqwatch.FIELDS):
            tracker.feed(row)
        tracker.flush()
        suites = cipher_names()
        for r in records:
            if r["verdict"] == "NO-ANSWER":
                self.unanswered += 1
                continue
            protocol = "quic" if r["transport"] == "QUIC" else "tls"
            ep = self.endpoint(protocol, r["server"], r["server_port"])
            if r["server_name"] != "-":
                ep["names"].add(r["server_name"])
            ep["clients"].add(r["client"])
            code = None if r["cipher_suite"] == "-" else int(r["cipher_suite"], 0)
            cipher = suites.get(code, r["cipher_suite"])
            kex = r["group"]
            if kex == "-":
                kex = "RSA key transport" if cipher.startswith("TLS_RSA_") else "unknown"
            ep["sessions"].add((r["tls"].replace("TLS", ""), cipher, kex))

        fields = ["ip.src", "ipv6.src", "tcp.srcport", "tls.handshake.certificate"]
        for row in tshark(path, "tls.handshake.certificate", fields):
            key = ("tls", row["ip.src"] or row["ipv6.src"], int(row["tcp.srcport"] or 0))
            if key in self.endpoints:  # ignores client certificates
                leaf = row["tls.handshake.certificate"].split(",")[0]
                self.add_cert(self.endpoints[key], bytes.fromhex(leaf.replace(":", "")), "captured")

    def read_ssh(self, path):
        clients = {}
        syn = "tcp.flags.syn == 1 && tcp.flags.ack == 0"
        for row in tshark(path, syn, ["tcp.stream", "tcp.srcport"]):
            clients[row["tcp.stream"]] = row["tcp.srcport"]
        streams = {}
        for row in tshark(path, "ssh.message_code == 20", SSH_FIELDS):
            from_client = row["tcp.srcport"] == clients[row["tcp.stream"]] if row["tcp.stream"] in clients \
                else int(row["tcp.srcport"]) > int(row["tcp.dstport"])
            streams.setdefault(row["tcp.stream"], {})["client" if from_client else "server"] = row
        for sides in streams.values():
            if len(sides) < 2:
                self.unanswered += 1
                continue
            client, server = sides["client"], sides["server"]

            def agreed(field):
                offered = server[field].split(",")
                return next((a for a in client[field].split(",") if a in offered), "unknown")

            ep = self.endpoint("ssh", server["ip.src"] or server["ipv6.src"], server["tcp.srcport"])
            ep["clients"].add(client["ip.src"] or client["ipv6.src"])
            ep["sessions"].add(("2.0", printable(agreed("ssh.encryption_algorithms_client_to_server")),
                                printable(agreed("ssh.kex_algorithms"))))
            ep.setdefault("hostkeys", set()).add(printable(agreed("ssh.server_host_key_algorithms")))

    def add_cert(self, ep, der, source):
        digest = hashlib.sha256(der).hexdigest()
        if digest not in self.certs:
            run = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-nameopt", "RFC2253",
                                  "-dateopt", "iso_8601", "-subject", "-issuer", "-startdate", "-enddate",
                                  "-text"], input=der, capture_output=True)
            if run.returncode:
                return
            text = run.stdout.decode(errors="replace")

            def find(pattern, default="unknown"):
                match = re.search(pattern, text, re.M)
                return printable(match.group(1).strip()) if match else default

            key = find(r"Public Key Algorithm: (.+)$")
            bits = find(r"Public-Key: \((\d+) bit\)", None)
            curve = find(r"NIST CURVE: (.+)$", None)
            key_name = {"rsaEncryption": f"RSA-{bits}", "id-ecPublicKey": f"ECDSA-{curve}"}.get(key, key)
            self.certs[digest] = {
                "subject": find(r"^subject=(.*)$"), "issuer": find(r"^issuer=(.*)$"),
                "from": find(r"^notBefore=(.*)$").replace(" ", "T"),
                "to": find(r"^notAfter=(.*)$").replace(" ", "T"),
                "key": key_name, "bits": int(bits) if bits else None,
                "signature": find(r"Signature Algorithm: (.+)$"), "source": source,
            }
        ep["certs"].add(digest)

    def probe(self):
        for (protocol, address, port), ep in self.endpoints.items():
            if protocol != "tls" or ep["certs"] or not ipaddress.ip_address(address).is_private:
                continue
            target = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
            for name in sorted(ep["names"]) or [None]:
                sni = ["-servername", name] if name else ["-noservername"]
                try:
                    out = subprocess.run(["openssl", "s_client", "-connect", target, "-showcerts", *sni],
                                         input=b"", capture_output=True, timeout=10).stdout.decode(errors="replace")
                except subprocess.TimeoutExpired:
                    continue
                pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
                if pem:
                    der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=pem.group().encode(),
                                         capture_output=True).stdout
                    self.add_cert(ep, der, "probed")

    # ---- assessment --------------------------------------------------------

    def assess(self, ep):
        """Return (priority, reason). Key exchange comes first: recorded traffic can be decrypted later."""
        kex = {kex_status(s[2]) for s in ep["sessions"]}
        auth = {signature_status(h) for h in ep.get("hostkeys", ())}
        for digest in ep["certs"]:
            cert = self.certs[digest]
            auth |= {signature_status(cert["key"]), signature_status(cert["signature"])}
        if WEAK in kex:
            return "HIGH", "classical key exchange in use" + (" by some clients" if SAFE in kex else "")
        if UNKNOWN in kex:
            return "REVIEW", "key exchange not identified"
        if WEAK in auth:
            return "MEDIUM", "key exchange is post-quantum, authentication is classical"
        if not auth or UNKNOWN in auth:
            return "REVIEW", "key exchange is post-quantum, certificate not identified"
        return "OK", "key exchange and authentication are post-quantum"

    # ---- output ------------------------------------------------------------

    def cyclonedx(self):
        components, depends = {}, {}

        def add(ref, name, properties, location=None, status=None):
            item = components.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                               "cryptoProperties": properties})
            if status:
                item["properties"] = [{"name": "pqwatch:quantumStatus", "value": status}]
            if location:
                seen = item.setdefault("evidence", {}).setdefault("occurrences", [])
                if {"location": location} not in seen:
                    seen.append({"location": location})
            return ref

        def algorithm(name, primitive, status, location=None):
            details = {"primitive": primitive}
            level = re.search(r"mlkem-?(512|768|1024)", name, re.I)
            if status == WEAK:
                details["nistQuantumSecurityLevel"] = 0
            elif level:
                details["nistQuantumSecurityLevel"] = ML_KEM_LEVEL[level.group(1)]
            return add(f"algorithm:{primitive}:{name}", name,
                       {"assetType": "algorithm", "algorithmProperties": details}, location,
                       None if status is None else status)

        for (protocol, address, port), ep in sorted(self.endpoints.items()):
            where = f"{protocol}://[{address}]:{port}" if ":" in address else f"{protocol}://{address}:{port}"
            priority, reason = self.assess(ep)
            cert_refs = []
            for digest in sorted(ep["certs"]):
                cert = self.certs[digest]
                key_alg = algorithm(cert["key"], "signature", signature_status(cert["key"]), where)
                sig_alg = algorithm(cert["signature"], "signature", signature_status(cert["signature"]), where)
                material = {"type": "public-key", "algorithmRef": key_alg}
                if cert["bits"]:
                    material["size"] = cert["bits"]
                key_ref = add(f"key:{digest}", f"public key of {cert['subject']}",
                              {"assetType": "related-crypto-material",
                               "relatedCryptoMaterialProperties": material}, where)
                ref = add(f"certificate:{digest}", cert["subject"], {
                    "assetType": "certificate", "certificateProperties": {
                        "subjectName": cert["subject"], "issuerName": cert["issuer"],
                        "notValidBefore": cert["from"], "notValidAfter": cert["to"],
                        "signatureAlgorithmRef": sig_alg, "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509"}}, where)
                depends[ref] = sorted({key_ref, sig_alg})
                depends[key_ref] = [key_alg]
                cert_refs.append(ref)
            host_refs = [algorithm(h, "signature", signature_status(h), where)
                         for h in sorted(ep.get("hostkeys", ()))]
            for version in sorted({s[0] for s in ep["sessions"]}):
                suites, refs = [], set(cert_refs + host_refs)
                for _, cipher, kex in sorted(s for s in ep["sessions"] if s[0] == version):
                    primitive = "kem" if kex.startswith("MLKEM") else \
                        "combiner" if kex_status(kex) == SAFE else \
                        "pke" if kex == "RSA key transport" else "key-agree"
                    kex_ref = algorithm(kex, primitive, kex_status(kex), where)
                    cipher_ref = algorithm(cipher, "other" if protocol != "ssh" else "unknown", None, where)
                    refs |= {kex_ref, cipher_ref}
                    entry = {"name": cipher, "algorithms": sorted({kex_ref, cipher_ref})}
                    if entry not in suites:
                        suites.append(entry)
                ref = f"protocol:{where}:{version}"
                add(ref, f"{'SSH' if protocol == 'ssh' else 'TLS'} {version} at {where}", {
                    "assetType": "protocol", "protocolProperties": {
                        "type": "ssh" if protocol == "ssh" else "tls", "version": version,
                        "cipherSuites": suites, "cryptoRefArray": sorted(refs)}}, where)
                components[ref]["properties"] = [
                    {"name": "pqwatch:priority", "value": priority},
                    {"name": "pqwatch:reason", "value": reason},
                    {"name": "pqwatch:serverNames", "value": " ".join(sorted(ep["names"])) or "-"},
                    {"name": "pqwatch:clients", "value": " ".join(sorted(ep["clients"]))}]
                depends[ref] = sorted(refs)

        return {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                         "tools": {"components": [{"type": "application", "name": "pqwatch-cbom",
                                                   "version": "0.1"}]}},
            "components": list(components.values()),
            "dependencies": [{"ref": r, "dependsOn": d} for r, d in sorted(depends.items())],
        }

    def rows(self):
        """Same per-endpoint rows summary() prints, returned instead of
        printed, so other consumers (an HTML report, a different CLI) can
        reuse the exact same assessment logic without re-deriving it."""
        order = {"HIGH": 0, "MEDIUM": 1, "REVIEW": 2, "OK": 3}
        rows = []
        for (protocol, address, port), ep in self.endpoints.items():
            priority, reason = self.assess(ep)
            name = ",".join(sorted(ep["names"])) or "-"
            kex = ",".join(sorted({s[2] for s in ep["sessions"]}))
            auth = sorted({self.certs[d]["key"] for d in ep["certs"]} | ep.get("hostkeys", set()))
            rows.append((order[priority], priority, protocol, f"{address}:{port}", name, kex,
                         ",".join(auth) or "not seen", len(ep["clients"]), reason))
        return rows

    def summary(self):
        rows = self.rows()
        line = "{:<7} {:<5} {:<22} {:<20} {:<30} {:<22} {:>7}  {}"
        print(line.format("PRIORITY", "VIA", "ENDPOINT", "NAME", "KEY EXCHANGE", "AUTHENTICATION",
                          "CLIENTS", "REASON"))
        for row in sorted(rows):
            print(line.format(*row[1:]))
        print(f"\n{len(rows)} endpoints, {len(self.certs)} certificates, "
              f"{self.unanswered} handshakes without an answer (not inventoried)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("-r", "--read", nargs="+", metavar="FILE", help="one or more capture files")
    source.add_argument("-i", "--interface", help="capture live, then analyse")
    ap.add_argument("-d", "--duration", type=int, default=60, help="live capture seconds (default: %(default)s)")
    ap.add_argument("-o", "--output", default="cbom.json", help="CBOM file (default: %(default)s)")
    ap.add_argument("--probe", action="store_true",
                    help="connect to private-address TLS servers to fetch certificates (needs permission)")
    args = ap.parse_args()

    inventory = Inventory()
    with tempfile.TemporaryDirectory(prefix="pqwatch-cbom-") as tmp:
        files = args.read
        if args.interface:
            files = [os.path.join(tmp, "live.pcapng")]
            subprocess.run(["dumpcap", "-q", "-i", args.interface, "-f", "tcp or udp",
                            "-a", f"duration:{args.duration}", "-w", files[0]], check=True)
        for path in files:
            inventory.read_tls(path)
            inventory.read_ssh(path)
    if args.probe:
        inventory.probe()
    if not inventory.endpoints:
        sys.exit("no completed handshakes found")
    inventory.summary()
    with open(args.output, "w") as f:
        json.dump(inventory.cyclonedx(), f, indent=2)
    print(f"CBOM written to {args.output}")


if __name__ == "__main__":
    main()

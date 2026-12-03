#!/usr/bin/env python3
"""pqwatch: report whether TLS and QUIC handshakes use post-quantum key exchange.

Reads handshake metadata through tshark, live or from a capture file. Nothing is
decrypted. It judges key exchange only, not certificates or signatures.
"""
import argparse
import collections
import csv
import hashlib
import re
import signal
import subprocess
import sys
import time

# TLS "supported groups" code points (IANA registry).
HYBRID = {0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00"}
PURE = {0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024"}
CLASSICAL = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519",
             0x001E: "x448", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
             0x0103: "ffdhe6144", 0x0104: "ffdhe8192"}
PQ = {**HYBRID, **PURE}
VERSIONS = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
# A ServerHello carrying this "random" value is really a HelloRetryRequest (RFC 8446).
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").hexdigest()

FIELDS = [
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "udp.srcport", "tcp.dstport", "udp.dstport", "tcp.stream", "udp.stream",
    "tls.handshake.type", "tls.handshake.random", "tls.handshake.version",
    "tls.handshake.extensions.supported_version", "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group",
    "tls.handshake.extensions_key_share_selected_group", "tls.handshake.server_named_curve",
    "tls.handshake.ja4", "tls.handshake.ciphersuite",
]
PENDING_TIMEOUT = 10  # seconds of capture time before an unfinished handshake is reported


def numbers(value):
    """Parse a comma-separated tshark field into ints, dropping GREASE placeholders."""
    out = []
    for part in filter(None, value.split(",")):
        n = int(part, 0)
        if not (n & 0x0F0F == 0x0A0A and n >> 8 == n & 0xFF):
            out.append(n)
    return out


def group_name(code):
    if code is None:
        return "-"
    return PQ.get(code) or CLASSICAL.get(code) or f"unknown(0x{code:04x})"


def clean(text):
    """Server names come off the wire: strip anything that could upset a terminal or spreadsheet."""
    text = re.sub(r"[^A-Za-z0-9._:\-\[\]]", "?", text)[:253]
    return "'" + text if text.startswith("-") and len(text) > 1 else text


def process_for(port, proto):
    """Name of the local program owning a source port. Only works while the socket is open."""
    try:
        out = subprocess.run(["ss", "-H", "-n", "-p", "-a", "-t" if proto == "tcp" else "-u",
                              f"sport = :{int(port)}"], capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError):
        return "-"
    found = re.search(r'users:\(\("([^"]+)"', out)
    return clean(found.group(1).replace(" ", "_")) if found else "-"


class Flow:
    def __init__(self, row, proto):
        self.time = float(row["frame.time_epoch"])
        self.proto = "QUIC" if proto == "udp" else "TCP"
        self.client = row["ip.src"] or row["ipv6.src"]
        self.cport = row[f"{proto}.srcport"]
        self.server = row["ip.dst"] or row["ipv6.dst"]
        self.sport = row[f"{proto}.dstport"]
        self.random = row["tls.handshake.random"]
        self.sni = "-"
        self.offered = None  # None means the ClientHello was not captured
        self.chosen = None
        self.cipher = None
        self.version = None
        self.retry = False
        self.ja4 = "-"
        self.process = "-"

    def verdict(self):
        if self.version is None:
            return "NO-ANSWER"
        if self.chosen in HYBRID:
            return "PQ-HYBRID"
        if self.chosen in PURE:
            return "PQ"
        if self.version == 0x0304 and self.chosen is None:
            return "UNKNOWN"  # resumption without a new key exchange
        if self.chosen is not None and self.chosen not in CLASSICAL:
            return "UNKNOWN"
        return "CLASSICAL"

    def reason(self):
        verdict = self.verdict()
        client_pq = None if self.offered is None else any(g in PQ for g in self.offered)
        if verdict == "NO-ANSWER":
            return "no ServerHello seen" + ("" if client_pq else "; client offered no PQ group")
        if verdict == "UNKNOWN":
            return "no recognised key exchange group"
        if verdict.startswith("PQ"):
            return "after HelloRetryRequest" if self.retry else "negotiated"
        if client_pq is None:
            return "ClientHello not captured"
        if not client_pq:
            return "client offered no PQ group"
        if self.version < 0x0304:
            return "server chose a pre-1.3 version"
        return "server chose classical despite PQ offer"

    def record(self):
        return {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.time)),
            "transport": self.proto, "client": self.client, "client_port": self.cport,
            "process": self.process, "server": self.server, "server_port": self.sport,
            "server_name": self.sni, "tls": VERSIONS.get(self.version, "-"),
            "group": group_name(self.chosen), "verdict": self.verdict(), "reason": self.reason(),
            "client_offered": " ".join(map(group_name, self.offered)) if self.offered else "-",
            "ja4": self.ja4,
            "cipher_suite": "-" if self.cipher is None else f"0x{self.cipher:04x}",
        }


class Tracker:
    def __init__(self, emit, live):
        self.emit, self.live = emit, live
        self.pending = {}
        self.done = collections.OrderedDict()  # (key, client random) of reported flows

    def finish(self, key):
        flow = self.pending.pop(key)
        self.done[(key, flow.random)] = True
        while len(self.done) > 10000:
            self.done.popitem(last=False)
        self.emit(flow.record())

    def feed(self, row):
        proto = "tcp" if row["tcp.stream"] else "udp"
        key = (proto, row[f"{proto}.stream"])
        now = float(row["frame.time_epoch"])
        for old in [k for k, f in self.pending.items() if now - f.time > PENDING_TIMEOUT]:
            self.finish(old)
        types = numbers(row["tls.handshake.type"])
        if 1 in types:
            self.client_hello(key, row, proto)
        if 2 in types:
            self.server_hello(key, row, proto)
        flow = self.pending.get(key)
        if flow and flow.version and flow.version < 0x0304:
            curve = numbers(row["tls.handshake.server_named_curve"])
            if curve:
                flow.chosen = curve[0]
            if 12 in types or 14 in types:
                self.finish(key)

    def client_hello(self, key, row, proto):
        random = row["tls.handshake.random"]
        if (key, random) in self.done:
            return  # retransmission
        flow = self.pending.get(key)
        if flow and flow.random != random:
            self.finish(key)
            flow = None
        if flow:
            return  # second ClientHello after a retry: keep the first offer
        flow = self.pending[key] = Flow(row, proto)
        flow.offered = numbers(row["tls.handshake.extensions_supported_group"])
        flow.sni = clean(row["tls.handshake.extensions_server_name"]) or "-"
        flow.ja4 = row["tls.handshake.ja4"] or "-"
        if self.live:
            flow.process = process_for(flow.cport, proto)

    def server_hello(self, key, row, proto):
        flow = self.pending.get(key)
        if row["tls.handshake.random"] == HRR_RANDOM:
            if flow:
                flow.retry = True
            return
        if not flow:
            if any(k == key for k, _ in self.done):
                return  # retransmission
            flow = self.pending[key] = Flow(row, proto)
            flow.client, flow.server = flow.server, flow.client
            flow.cport, flow.sport = flow.sport, flow.cport
            flow.random = ""
        versions = numbers(row["tls.handshake.extensions.supported_version"]) or \
            numbers(row["tls.handshake.version"])
        flow.version = versions[0] if versions else None
        suites = numbers(row["tls.handshake.ciphersuite"])
        flow.cipher = suites[0] if suites else None
        if flow.version == 0x0304:
            share = numbers(row["tls.handshake.extensions_key_share_group"])
            flow.chosen = share[0] if share else None
            self.finish(key)

    def flush(self):
        for key in list(self.pending):
            self.finish(key)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("-r", "--read", metavar="FILE", help="analyse a capture file")
    source.add_argument("-i", "--interface", help="capture live, e.g. wlp0s20f3 or lo")
    ap.add_argument("-f", "--filter", default="tcp or udp", help="live capture filter (default: %(default)s)")
    ap.add_argument("-d", "--duration", type=int, help="stop a live capture after N seconds")
    ap.add_argument("--csv", metavar="FILE", help="also write results to a CSV file")
    ap.add_argument("--redact", action="store_true", help="replace client addresses with client-1, client-2, ...")
    args = ap.parse_args()

    cmd = ["tshark", "-n", "-l", "-Y", "tls.handshake.type in {1, 2, 12, 14}", "-T", "fields",
           "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    if args.read:
        cmd += ["-r", args.read]
    else:
        cmd += ["-i", args.interface, "-f", args.filter]
        if args.duration:
            cmd += ["-a", f"duration:{args.duration}"]
    for field in FIELDS:
        cmd += ["-e", field]

    aliases, counts, hosts = {}, collections.Counter(), {}
    out_file = open(args.csv, "w", newline="") if args.csv else None
    writer = None
    line = "{:<9} {:<5} {:<21} {:<12} {:<34} {:<7} {:<22} {}"
    print(line.format("VERDICT", "VIA", "CLIENT", "PROCESS", "SERVER", "TLS", "GROUP", "REASON"))

    def emit(rec):
        nonlocal writer
        if args.redact:
            rec["client"] = aliases.setdefault(rec["client"], f"client-{len(aliases) + 1}")
        name = rec["server_name"] if rec["server_name"] != "-" else rec["server"]
        print(line.format(rec["verdict"], rec["transport"], rec["client"], rec["process"],
                          f"{name}:{rec['server_port']}", rec["tls"], rec["group"], rec["reason"]), flush=True)
        counts[rec["verdict"]] += 1
        hosts.setdefault(name, set()).add(rec["verdict"])
        if out_file:
            if writer is None:
                writer = csv.DictWriter(out_file, fieldnames=rec.keys())
                writer.writeheader()
            writer.writerow(rec)
            out_file.flush()

    tracker = Tracker(emit, live=bool(args.interface))
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    interrupted = False
    try:
        for raw in proc.stdout:
            values = raw.rstrip("\n").split("\t")
            if len(values) == len(FIELDS):
                tracker.feed(dict(zip(FIELDS, values)))
    except KeyboardInterrupt:
        interrupted = True
        proc.terminate()
    status = proc.wait()
    tracker.flush()
    if out_file:
        out_file.close()

    total = sum(counts.values())
    print(f"\n{total} handshakes, {len(hosts)} distinct servers")
    for verdict, n in counts.most_common():
        print(f"  {verdict:<10} {n:>4}  ({100 * n / total:.0f}%)")
    if status and not interrupted:
        sys.exit(f"tshark exited with status {status}")


if __name__ == "__main__":
    main()

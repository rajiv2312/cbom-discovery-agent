# pqwatch

Shows whether the TLS and QUIC connections in your traffic use post-quantum key exchange.
It reads handshake metadata through `tshark`. Nothing is decrypted.

## Requirements

Python 3 and `tshark` 4.2 or newer (for JA4). Live capture needs membership of the `wireshark` group.
The lab test also needs OpenSSL 3.5 or newer. Tested with Python 3.14, tshark 4.6.4, OpenSSL 3.5.5.

## Use

    ./pqwatch.py -i wlp0s20f3                 # live, Ctrl-C to stop and see the summary
    ./pqwatch.py -i wlp0s20f3 -d 60 --redact  # 60 seconds, client addresses hidden
    ./pqwatch.py -r capture.pcapng --csv out.csv
    ./test_lab.py                             # self-test on loopback

Find interface names with `dumpcap -D`.

## Verdicts

| Verdict | Meaning |
|---|---|
| PQ-HYBRID | Classical and ML-KEM (or draft Kyber) key exchange combined |
| PQ | ML-KEM alone |
| CLASSICAL | No post-quantum key exchange. The reason column says which side caused it |
| NO-ANSWER | No ServerHello seen: rejected, dropped or not captured |
| UNKNOWN | No recognised group, for example resumption without a new key exchange |

## Limits

- Key exchange only. Certificates and signatures are not checked.
- TLS over TCP, and QUIC. SSH, VPNs and other protocols are ignored.
- Encrypted Client Hello hides the real server name.
- Program names appear only in live mode, for your own user's connections that are still open.
- In live mode, an unanswered handshake is reported when a later handshake arrives or on exit.
- You see only traffic that reaches your interface.
- QUIC replies have not been tested yet; only the client side has been confirmed.

## Privacy and permission

Capture only on machines and networks you are authorised to monitor. Output lists the servers
visited, even with `--redact`, which hides client addresses only. Do not publish captures or CSV
files from real traffic.

## Cryptographic bill of materials (cbom.py)

    ./cbom.py -r day1.pcapng day2.pcapng -o cbom.json   # from capture files
    ./cbom.py -i wlp0s20f3 -d 300                       # capture 5 minutes, then analyse
    ./cbom.py -r capture.pcapng --probe                 # also fetch certificates
    ./test_cbom.py                                      # self-test on loopback

Writes a CycloneDX 1.6 file listing algorithms, certificates, public keys and protocols per
server, and prints a priority table.

| Priority | Meaning |
|---|---|
| HIGH | Classical key exchange: traffic recorded now could be decrypted later |
| MEDIUM | Post-quantum key exchange, classical certificate or SSH host key |
| REVIEW | Something could not be identified |
| OK | Both key exchange and authentication are post-quantum |

`--probe` opens new connections to discovered TLS servers on private addresses. Use it only with
permission. A probed certificate is what the server gave this tool, which can differ from what it
gave the original client.

This is a network view only. It cannot see data at rest, signing of code or documents, keys in
stores or hardware modules, libraries that were not used, IPsec, or other protocols. SSH host keys
and ciphers are taken from the negotiation lists. For certificates, only the server's own (leaf)
certificate is recorded, not the chain. A report lists internal hosts and weak points: treat it as
confidential.

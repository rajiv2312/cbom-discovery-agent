#!/usr/bin/env python3
"""Checks the governance-layer additions: org policy comparison (distinct
from the SAFE/WEAK/UNKNOWN PQC taxonomy), run-to-run drift tracking, and
the remediation-queue file. All three operate on the same row shape the
rest of the project already produces, so they're tested against real rows
from the real filesystem fixtures, not synthetic data.
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from tasks import Task                       # noqa: E402
from workers_extra import scan_filesystem_certs  # noqa: E402
from aggregate import build_extra_components  # noqa: E402
from ownership import load_registry, annotate_rows  # noqa: E402
from policy import load_policy, evaluate as evaluate_policy  # noqa: E402
from remediation import write_remediation_queue  # noqa: E402
import drift                                  # noqa: E402

LAB = os.path.join(HERE, "lab")
checks = {}


def check(name, ok):
    checks[name] = bool(ok)


def test_policy():
    finding = scan_filesystem_certs(Task(type="scan_filesystem_certs", target=os.path.join(LAB, "filesystem")))
    _, _, rows = build_extra_components([finding])
    policy = load_policy(os.path.join(LAB, "policy.json"))
    violations = evaluate_policy(rows, policy)

    by_loc = {v["location"]: v for v in violations}
    apiserver = os.path.join(LAB, "filesystem", "var", "lib", "k8s", "pki", "apiserver.crt")
    check("RSA-2048 cert flagged as a policy violation despite being merely WEAK (not HIGH) in PQC terms",
          apiserver in by_loc and "3072-bit" in by_loc[apiserver]["violations"][0])
    legacy = os.path.join(LAB, "filesystem", "etc", "ssl", "legacy-rsa1024.crt")
    check("legacy RSA-1024/SHA-1 cert flagged for both key-size and banned-hash violations",
          legacy in by_loc and len(by_loc[legacy]["violations"]) == 2)
    jks = os.path.join(LAB, "filesystem", "opt", "java-app", "app-keystore.jks")
    check("default-password keystore flagged as a credential-rotation policy violation",
          jks in by_loc and any("default password" in v for v in by_loc[jks]["violations"]))

    modern = os.path.join(LAB, "filesystem", "etc", "ssl", "modern-ecdsa.crt")
    check("a fully policy-compliant ECDSA-P256 cert still carries a NIST IR 8547 "
          "deprecation advisory, distinct from a violation",
          modern in by_loc and by_loc[modern]["violations"] == []
          and any("2030" in a for a in by_loc[modern]["advisories"]))
    check("the 3072-bit-violating RSA-2048 cert also carries the same NIST advisory "
          "alongside its policy violation -- the two are independent",
          apiserver in by_loc and any("2030" in a for a in by_loc[apiserver]["advisories"]))


def test_remediation_queue():
    finding = scan_filesystem_certs(Task(type="scan_filesystem_certs", target=os.path.join(LAB, "filesystem")))
    _, _, rows = build_extra_components([finding])
    registry = load_registry(os.path.join(LAB, "asset_registry.json"))
    annotated = annotate_rows(rows, registry)
    with tempfile.TemporaryDirectory() as tmp:
        path = write_remediation_queue(annotated, os.path.join(tmp, "queue.md"))
        text = open(path).read()
        check("remediation queue groups findings by owner, not a flat list", "## " in text)
        check("remediation queue only lists HIGH/MEDIUM, not every OK/REVIEW row",
              text.count("- [ ]") == sum(1 for r in annotated if r[1] in ("HIGH", "MEDIUM")))
        check("remediation queue explicitly documents itself as a ticketing stand-in",
              "ticketing" in text.lower())


def test_drift():
    rows_a = [[0, "HIGH", "fs", "a.crt", "-", "RSA-1024", "-", 0, "weak"],
              [0, "HIGH", "fs", "b.crt", "-", "RSA-1024", "-", 0, "weak"],
              [0, "OK", "fs", "c.crt", "-", "Ed25519", "-", 0, "fine"]]
    rows_b = [[0, "OK", "fs", "a.crt", "-", "ML-DSA", "-", 0, "rotated to PQC"],   # resolved
              [0, "HIGH", "fs", "b.crt", "-", "RSA-1024", "-", 0, "weak"],         # unchanged HIGH
              [0, "HIGH", "fs", "d.crt", "-", "RSA-1024", "-", 0, "new finding"],  # new HIGH
              [0, "OK", "fs", "c.crt", "-", "Ed25519", "-", 0, "fine"]]
    with tempfile.TemporaryDirectory() as tmp:
        pa, pb = os.path.join(tmp, "a.json"), os.path.join(tmp, "b.json")
        json.dump(rows_a, open(pa, "w"))
        json.dump(rows_b, open(pb, "w"))
        result = drift.diff(pa, pb)
        check("drift: correctly identifies the resolved finding", ("fs", "a.crt") in result["resolved"]
              and ("fs", "a.crt") not in result["new_high"])
        check("drift: correctly identifies the genuinely new HIGH finding",
              result["new_high"] == [("fs", "d.crt")])
        check("drift: correctly identifies the still-unresolved HIGH as neither new nor resolved",
              result["unchanged_high"] == [("fs", "b.crt")])
        check("drift: a finding with no priority change produces no noise",
              ("fs", "c.crt") not in result["new_high"] and ("fs", "c.crt") not in result["resolved"])


def main():
    test_policy()
    test_remediation_queue()
    test_drift()
    print("\ngovernance-layer results")
    for name, ok in checks.items():
        print(f"  {'pass' if ok else 'FAIL'}  {name}")
    print(f"{sum(checks.values())}/{len(checks)} passed")
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()

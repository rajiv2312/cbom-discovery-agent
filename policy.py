"""Checks findings against an organization's own crypto policy -- a
different question from the SAFE/WEAK/UNKNOWN classification the rest of
this project uses. That classification answers "is this quantum-safe?";
a policy can be stricter *today*, for reasons that have nothing to do with
PQC (an insurer's minimum key size, a client contract's TLS floor, an
internal standard that predates and exceeds NIST's general guidance). An
RSA-2048 certificate is a routine WEAK (classical, not yet broken) in the
PQC taxonomy and can still be a policy violation right now if the
organization's own standard calls for 3072-bit RSA.

lab/policy.json is one fictional organization's standard, not a universal
rule -- the point is that the comparison is pluggable, not what numbers are in it.
"""
import json
import re

RSA_RE = re.compile(r"RSA-(\d+)")
ECDSA_RE = re.compile(r"ECDSA-(\S+)")


def load_policy(path):
    with open(path) as f:
        return json.load(f)


def _violations_for_row(row, policy):
    _, priority, via, location, name, algo, sig, clients, reason = row[:9]
    violations = []

    rsa_m = RSA_RE.search(algo or "")
    if rsa_m and int(rsa_m.group(1)) < policy["min_rsa_bits"]:
        violations.append(f"RSA-{rsa_m.group(1)} is below the org minimum of "
                           f"{policy['min_rsa_bits']}-bit RSA")

    ecdsa_m = ECDSA_RE.search(algo or "")
    if ecdsa_m and ecdsa_m.group(1) not in policy["allowed_ecdsa_curves"]:
        violations.append(f"ECDSA curve {ecdsa_m.group(1)} is not on the org's approved curve list")

    for banned in policy["banned_signature_algorithms"]:
        if sig and banned.lower() in sig.lower():
            violations.append(f"signature algorithm uses {banned}, banned by org policy")
            break

    if policy.get("require_default_passwords_rotated") and "default password" in (reason or ""):
        violations.append("keystore/vault credential still on its default password, "
                           "required to be rotated by org policy")

    return violations


def evaluate(rows, policy):
    """Returns a list of {location, name, algorithm, violations} for any row
    that fails the policy, independent of its SAFE/WEAK/UNKNOWN priority --
    a row can be OK/REVIEW in the PQC taxonomy and still show up here."""
    out = []
    for row in rows:
        violations = _violations_for_row(row, policy)
        if violations:
            _, priority, via, location, name, algo, sig = row[:7]
            out.append({"location": location, "name": name, "algorithm": algo,
                        "pq_priority": priority, "violations": violations})
    return out

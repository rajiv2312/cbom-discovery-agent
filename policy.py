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
rule -- the point is that the comparison is pluggable, not what numbers are
in it. Its thresholds are still sourced from real NIST guidance rather than
picked arbitrarily, so the fiction is only "this is our policy," not "these
numbers mean something":
  - min_rsa_bits (3072): NIST SP 800-57 Part 1 Rev. 5's security-strength
    table -- RSA-3072 is the ~128-bit floor NIST is moving new use toward;
    RSA-2048 is only ~112-bit.
  - allowed_ecdsa_curves: FIPS 186-5 (2023) + NIST SP 800-186's recommended
    prime Weierstrass curves (P-256/P-384/P-521).
  - banned_signature_algorithms (md5, sha1): NIST SP 800-131A Rev. 2
    disallows both for digital signature generation.
  - banned_tls_versions: NIST SP 800-52 Rev. 2 + RFC 8996 deprecate TLS
    1.0/1.1 and SSLv3.
  - classical_pubkey_deprecated_after / disallowed_after (2030 / 2035):
    NIST IR 8547 (final, 2026-10-27) -- RSA, ECDSA, EdDSA, and classical
    Diffie-Hellman key establishment are deprecated after 2030 *at every
    NIST-approved strength*, not just below-minimum ones, and disallowed
    under NIST standards/guidelines after 2035. A cert that clears every
    other check here (RSA-3072+, an approved curve) still rides this clock
    for being classical at all -- which is exactly why it's surfaced as a
    separate "advisory" below, not folded into "violations": nothing is
    non-compliant *today* solely for being classical public-key crypto,
    but every one of these findings has a known expiration date regardless
    of how well-configured it is right now.
"""
import json
import re

RSA_RE = re.compile(r"RSA-(\d+)")
ECDSA_RE = re.compile(r"ECDSA-(\S+)")
CLASSICAL_PUBKEY_RE = re.compile(r"RSA|ECDSA|EdDSA|Ed25519|Ed448|DH\b", re.I)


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


def _advisories_for_row(row, policy):
    """NIST IR 8547's deprecation clock, tracked separately from
    `violations`: a finding can be perfectly within org policy (RSA-3072,
    an approved curve) and still be on this list, because the clock runs
    against being classical at all, not against any one key size or curve.
    """
    _, priority, via, location, name, algo, sig, clients, reason = row[:9]
    deprecated = policy.get("classical_pubkey_deprecated_after")
    disallowed = policy.get("classical_pubkey_disallowed_after")
    if not deprecated or not CLASSICAL_PUBKEY_RE.search(f"{algo or ''} {sig or ''}"):
        return []
    return [f"classical public-key algorithm -- NIST IR 8547 deprecates this after "
            f"{deprecated} and disallows it under NIST standards/guidelines after "
            f"{disallowed}, regardless of key size or curve"]


def evaluate(rows, policy):
    """Returns a list of {location, name, algorithm, violations, advisories}
    for any row that fails the policy or carries a NIST-timeline advisory,
    independent of its SAFE/WEAK/UNKNOWN priority -- a row can be OK/REVIEW
    in the PQC taxonomy and still show up here for either reason."""
    out = []
    for row in rows:
        violations = _violations_for_row(row, policy)
        advisories = _advisories_for_row(row, policy)
        if violations or advisories:
            _, priority, via, location, name, algo, sig = row[:7]
            out.append({"location": location, "name": name, "algorithm": algo,
                        "pq_priority": priority, "violations": violations,
                        "advisories": advisories})
    return out

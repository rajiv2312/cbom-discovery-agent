"""Joins discovery findings to a system name and an owning team -- the
business/compliance context a real enterprise CBOM program layers onto every
technical finding, so a HIGH on an internet-facing payment gateway doesn't
read identically to a HIGH on an idle dev VM.

In a real organization this join is a live CMDB lookup (ServiceNow, a Device42
instance, an internal inventory API), not a static file -- ownership changes
too often for a checked-in file to stay accurate. `lab/asset_registry.json`
is the honest stand-in for that: the join logic below (`lookup`/`annotate_rows`)
is written so swapping `load_registry()` for a live CMDB API call is a
one-function change, not a rearchitecture.
"""
import json

UNMAPPED = {"system": "(unmapped)", "owner": "(unmapped)", "criticality": "unknown", "internet_facing": None}


def load_registry(path):
    with open(path) as f:
        return json.load(f)


def _matches(entry, via, name, location):
    m = entry["match"]
    if m.get("via") and m["via"] != via:
        return False
    if "name_equals" in m:
        return name == m["name_equals"]
    if "location_prefix" in m:
        return m["location_prefix"] in location
    return False


def lookup(registry, via, name, location):
    candidates = [e for e in registry if _matches(e, via, name, location)]
    if not candidates:
        return UNMAPPED
    # A location can fall under more than one prefix (e.g. a path nested
    # under both a broad and a narrow entry); the most specific one wins.
    candidates.sort(key=lambda e: len(e["match"].get("location_prefix", "")), reverse=True)
    best = candidates[0]
    return {"system": best["system"], "owner": best["owner"],
            "criticality": best.get("criticality", "unknown"),
            "internet_facing": best.get("internet_facing")}


def annotate_rows(rows, registry):
    """rows: the 9-tuple shape Inventory.rows()/build_extra_components() use
    -- (sort_key, priority, via, location, name, algo, sig, clients, reason).
    Returns 11-tuples with (system, owner) appended. An unmatched finding
    gets an explicit "(unmapped)" rather than being silently dropped, the
    same honesty this project applies elsewhere to locked keystores and
    unconfirmed key references: a gap in the registry is itself worth
    surfacing, not hiding.
    """
    out = []
    for row in rows:
        _, priority, via, location, name, algo, sig, clients, reason = row
        info = lookup(registry, via, name, location)
        out.append(row + (info["system"], info["owner"]))
    return out

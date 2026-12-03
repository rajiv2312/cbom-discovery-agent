"""Compares two runs' row exports and reports what changed -- the lifecycle
question a single snapshot can't answer: is remediation actually landing,
or did yesterday's HIGH just get a new bom-ref and vanish from view? Keys
off (via, location), which is stable across runs for everything except live
network endpoints on randomized lab ports (a known limitation, same one
asset-registry matching hits -- see ownership.py).

Reads the orchestrator's *-rows.json export, not the CycloneDX file: the
CBOM's own "priority" property only exists on network-endpoint components
(it's pqwatch/cbom.py's own field), not on the filesystem/code/vault
components build_extra_components() emits, so the CBOM JSON alone can't
answer "what changed" across every surface -- the flat row list can.
"""
import json


def load_rows(rows_json_path):
    with open(rows_json_path) as f:
        rows = json.load(f)
    return {(r[2], r[3]): r[1] for r in rows}  # (via, location) -> priority


def diff(old_rows_path, new_rows_path):
    old = load_rows(old_rows_path)
    new = load_rows(new_rows_path)
    new_high = [loc for loc, p in new.items() if p == "HIGH" and old.get(loc) != "HIGH"]
    resolved = [loc for loc, p in old.items() if p == "HIGH" and new.get(loc) != "HIGH"]
    regressed = [loc for loc in new if loc in old and new[loc] != old[loc]
                 and loc not in new_high and loc not in resolved]
    unchanged_high = [loc for loc, p in new.items() if p == "HIGH" and old.get(loc) == "HIGH"]
    return {"new_high": sorted(new_high), "resolved": sorted(resolved),
            "regressed": sorted(regressed), "unchanged_high": sorted(unchanged_high)}


def print_diff(result):
    print(f"New HIGH findings since last run: {len(result['new_high'])}")
    for via, loc in result["new_high"]:
        print(f"  + [{via}] {loc}")
    print(f"Resolved since last run: {len(result['resolved'])}")
    for via, loc in result["resolved"]:
        print(f"  - [{via}] {loc}")
    if result["regressed"]:
        print(f"Priority changed (neither new nor resolved): {len(result['regressed'])}")
        for via, loc in result["regressed"]:
            print(f"  ~ [{via}] {loc}")
    print(f"Still HIGH, unresolved: {len(result['unchanged_high'])}")

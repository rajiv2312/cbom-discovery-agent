#!/usr/bin/env python3
"""Local planner/worker orchestrator: the plan -> dispatch -> replan loop
run standalone, so the discovery logic can be built and tested before any
integration with a larger agentic security platform.

Usage:
    ./orchestrator.py HOST [HOST ...]
    ./orchestrator.py --targets targets.txt
"""
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from planner import Planner
from worker import run_task
from aggregate import build_inventory, build_extra_components, print_extra_summary
from report import generate_html_report
from ownership import load_registry, annotate_rows
from policy import load_policy, evaluate as evaluate_policy
from remediation import write_remediation_queue
import preflight
import drift


def run(targets, max_workers=8, verbose=True):
    planner = Planner(targets)
    pending = planner.initial_tasks()
    all_findings = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        while pending:
            futures = {pool.submit(run_task, t): t for t in pending}
            pending = []
            for fut in as_completed(futures):
                finding = fut.result()
                all_findings.append(finding)
                if verbose:
                    status = "ok" if finding.ok else f"FAILED: {finding.error}"
                    print(f"[{finding.task.type}] {finding.task.target} -> {status}", file=sys.stderr)
                pending.extend(planner.replan(finding))

    return all_findings


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("hosts", nargs="*", help="host or host:port targets")
    ap.add_argument("--targets", help="file with one host per line")
    ap.add_argument("--out", default="out/cbom.json")
    ap.add_argument("--registry", default=os.path.join(os.path.dirname(__file__), "lab", "asset_registry.json"),
                     help="asset registry JSON mapping findings to system/owner "
                          "(CMDB stand-in; a real deployment replaces this with a live CMDB lookup)")
    ap.add_argument("--policy", default=os.path.join(os.path.dirname(__file__), "lab", "policy.json"),
                     help="org crypto policy JSON to check findings against, in addition to "
                          "the SAFE/WEAK/UNKNOWN PQC classification")
    ap.add_argument("--diff", help="a previous run's *-rows.json export, to report drift against")
    args = ap.parse_args()

    targets = list(args.hosts)
    if args.targets:
        targets += [l.strip() for l in open(args.targets) if l.strip() and not l.startswith("#")]
    if not targets:
        ap.error("no targets given (positional hosts or --targets file)")

    preflight.report(Planner(targets).initial_tasks(), sys.stderr)
    findings = run(targets)
    inv = build_inventory(findings)
    extra_components, extra_depends, extra_rows = build_extra_components(findings)

    print(file=sys.stderr)
    inv.summary()
    if extra_rows:
        print(file=sys.stderr)
        print_extra_summary(extra_rows)

    cdx = inv.cyclonedx()
    cdx["components"].extend(extra_components)
    cdx["dependencies"].extend({"ref": r, "dependsOn": d} for r, d in sorted(extra_depends.items()))

    with open(args.out, "w") as f:
        json.dump(cdx, f, indent=2)
    print(f"\nCBOM written to {args.out}", file=sys.stderr)

    raw = [{"type": fnd.task.type, "target": fnd.task.target, "ok": fnd.ok,
            "error": fnd.error, "data": fnd.data} for fnd in findings]
    with open(args.out.replace(".json", "-raw.json"), "w") as f:
        json.dump(raw, f, indent=2)

    report_path = args.out.replace(".json", "-report.html")
    all_rows = inv.rows() + extra_rows
    if args.registry and os.path.exists(args.registry):
        registry = load_registry(args.registry)
        all_rows = annotate_rows(all_rows, registry)
        unmapped = sum(1 for r in all_rows if len(r) >= 10 and r[9] == "(unmapped)")
        if unmapped:
            print(f"{unmapped} of {len(all_rows)} findings have no asset-registry match "
                  f"(not in {args.registry})", file=sys.stderr)
    generate_html_report(all_rows, report_path)
    print(f"HTML report written to {report_path}", file=sys.stderr)

    rows_path = args.out.replace(".json", "-rows.json")
    with open(rows_path, "w") as f:
        json.dump(all_rows, f)

    if args.policy and os.path.exists(args.policy):
        policy = load_policy(args.policy)
        results = evaluate_policy(all_rows, policy)
        violations = [r for r in results if r["violations"]]
        advisories = [r for r in results if r["advisories"] and not r["violations"]]
        print(f"\n{len(violations)} org policy violation(s) under '{policy['name']}' "
              f"(independent of PQC priority):", file=sys.stderr)
        for v in violations:
            print(f"  [{v['pq_priority']}] {v['location']}: {'; '.join(v['violations'])}", file=sys.stderr)
        if advisories:
            print(f"\n{len(advisories)} NIST IR 8547 deprecation-timeline advisory(ies) "
                  f"(not a violation today, but on a known clock):", file=sys.stderr)
            for a in advisories:
                print(f"  [{a['pq_priority']}] {a['location']}: {'; '.join(a['advisories'])}", file=sys.stderr)

    queue_path = args.out.replace(".json", "-remediation.md")
    write_remediation_queue(all_rows, queue_path)
    print(f"\nRemediation queue written to {queue_path}", file=sys.stderr)

    if args.diff and os.path.exists(args.diff):
        print(f"\nDrift vs. {args.diff}:", file=sys.stderr)
        drift.print_diff(drift.diff(args.diff, rows_path))


if __name__ == "__main__":
    main()

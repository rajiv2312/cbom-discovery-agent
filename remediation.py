"""Writes a local remediation-queue file from a run's findings -- the honest
stand-in for filing into a real ticketing system (ServiceNow, Jira), which
this environment has no API access to. Grouped by owner so each team gets
its own checklist instead of one undifferentiated pile; a real deployment
replaces this file write with a ticket-creation API call per item, same
shape, same grouping.
"""
import time


def write_remediation_queue(rows, out_path):
    """rows: 9- or 11-tuples (ownership-annotated or not). Only HIGH/MEDIUM
    findings go on the queue -- OK needs no action, and REVIEW means the
    tooling couldn't classify it, not that it's provenly actionable."""
    actionable = [r for r in rows if r[1] in ("HIGH", "MEDIUM")]
    by_owner = {}
    for r in actionable:
        owner = r[10] if len(r) >= 11 else "(unmapped -- no asset registry entry)"
        by_owner.setdefault(owner, []).append(r)

    lines = [f"# Remediation queue", "",
              f"Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())} -- "
              f"{len(actionable)} actionable finding(s) across {len(by_owner)} owner group(s).", "",
              "Stand-in for a real ticketing integration: in an enterprise deployment each "
              "checklist item below becomes a ticket filed against its owning team via the "
              "ticketing system's API, not a line in a markdown file.", ""]
    for owner in sorted(by_owner):
        group = sorted(by_owner[owner], key=lambda r: r[0])
        lines.append(f"## {owner} ({len(group)})")
        lines.append("")
        for r in group:
            _, priority, via, location, name, algo, sig, clients, reason = r[:9]
            system = r[9] if len(r) >= 11 else None
            prefix = f"**[{priority}]** `{location}`"
            if system and system != "(unmapped)":
                prefix += f" ({system})"
            lines.append(f"- [ ] {prefix} -- {algo}: {reason}")
        lines.append("")

    with open(out_path, "w") as f:
        f.write("\n".join(lines))
    return out_path

"""Renders a self-contained static HTML report from the same row data the
terminal summary prints -- so a non-technical stakeholder has something to
open and skim instead of a JSON file or a scrollback buffer. No JS, no
external assets: one file, safe to email or drop in a shared drive.
"""
import html as html_lib
import time

PRIORITY_COLOR = {
    "HIGH": ("#c0392b", "#fdecea"),
    "MEDIUM": ("#b9770e", "#fef5e7"),
    "REVIEW": ("#2471a3", "#eaf2f8"),
    "OK": ("#1e8449", "#eafaf1"),
}

STYLE = """
body{font-family:-apple-system,"Segoe UI",Arial,sans-serif;color:#1a1a1a;background:#fbfaf7;
  margin:0;padding:40px 32px 64px;}
.wrap{max-width:1180px;margin:0 auto;}
h1{font-size:22px;margin:0 0 4px;}
.subtitle{color:#6b6b6b;font-size:13.5px;margin:0 0 28px;}
.counts{display:flex;gap:14px;margin-bottom:28px;flex-wrap:wrap;}
.count{flex:1;min-width:120px;background:#fff;border:1px solid #d8d2c4;border-radius:10px;
  padding:14px 16px;}
.count .n{font-size:26px;font-weight:700;}
.count .l{font-size:11.5px;color:#6b6b6b;text-transform:uppercase;letter-spacing:.03em;margin-top:2px;}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;
  border:1px solid #d8d2c4;}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.03em;color:#6b6b6b;
  padding:10px 12px;border-bottom:1px solid #d8d2c4;background:#f4f1ea;}
td{padding:9px 12px;font-size:12.5px;border-bottom:1px solid #ece8de;vertical-align:top;}
tr:last-child td{border-bottom:none;}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:10.5px;font-weight:700;
  letter-spacing:.02em;}
.loc{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11.5px;white-space:nowrap;
  overflow:hidden;text-overflow:ellipsis;max-width:260px;display:inline-block;}
.via{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;color:#6b6b6b;}
footer{color:#9a9488;font-size:11px;margin-top:24px;}
"""

PRIORITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "REVIEW": 2, "OK": 3}


def _badge(priority):
    fg, bg = PRIORITY_COLOR.get(priority, ("#555", "#eee"))
    return f'<span class="badge" style="color:{fg};background:{bg};">{priority}</span>'


def _esc(v):
    return html_lib.escape(str(v))


def generate_html_report(rows, out_path, title="Crypto Discovery -- CBOM Report"):
    """rows: an iterable of 9-tuples, the same shape Inventory.rows() and
    build_extra_components()'s `rows` return -- (sort_key, priority, via,
    location, name, algorithm, signature, clients, reason). Mixing network
    and filesystem/code/vault rows in one list is the point: one table,
    one priority ordering, regardless of which surface a finding came from.
    """
    rows = sorted(rows)
    counts = {"HIGH": 0, "MEDIUM": 0, "REVIEW": 0, "OK": 0}
    for r in rows:
        counts[r[1]] = counts.get(r[1], 0) + 1

    count_cards = "".join(
        f'<div class="count"><div class="n" style="color:{PRIORITY_COLOR[p][0]}">{counts[p]}</div>'
        f'<div class="l">{p}</div></div>'
        for p in ("HIGH", "MEDIUM", "REVIEW", "OK"))

    body_rows = []
    for row in rows:
        _, priority, via, location, name, algo, sig, clients, reason = row[:9]
        system, owner = row[9:11] if len(row) >= 11 else ("-", "-")
        body_rows.append(
            "<tr>"
            f"<td>{_badge(priority)}</td>"
            f'<td class="via">{_esc(via)}</td>'
            f'<td><span class="loc" title="{_esc(location)}">{_esc(location)}</span></td>'
            f"<td>{_esc(system) if system and system != '-' else ''}</td>"
            f"<td>{_esc(owner) if owner and owner != '-' else ''}</td>"
            f"<td>{_esc(algo)}</td>"
            f"<td>{_esc(sig) if sig and sig != '-' else ''}</td>"
            f"<td>{_esc(reason)}</td>"
            "</tr>")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{_esc(title)}</title>
<style>{STYLE}</style>
</head>
<body>
<div class="wrap">
<h1>{_esc(title)}</h1>
<p class="subtitle">Generated {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())} &middot;
{len(rows)} findings across every discovery surface in one pass &middot;
full detail in the accompanying <a href="https://cyclonedx.org/" target="_blank"
rel="noopener">CycloneDX</a> CBOM (cbom.json)</p>
<div class="counts">{count_cards}</div>
<table>
<thead><tr><th>Priority</th><th>Via</th><th>Location</th><th>System</th><th>Owner</th>
<th>Algorithm / Type</th><th>Sig / Cipher</th><th>Reason</th></tr></thead>
<tbody>{''.join(body_rows)}</tbody>
</table>
<footer>crypto-discovery-agent &middot; CycloneDX CBOM generated alongside this report &middot;
discovery only, no exploitation capability</footer>
</div>
</body>
</html>
"""
    with open(out_path, "w") as f:
        f.write(html)
    return out_path

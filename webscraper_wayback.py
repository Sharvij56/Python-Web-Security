#!/usr/bin/env python3
"""
robots_ai_tracker.py
──────────────────────────────────────────────────────────────────────────────
Tracks AI bot permissions in robots.txt over time using the Wayback Machine
CDX API. Samples the robots.txt monthly and reports when each AI token was
allowed or disallowed.

Usage:
    python robots_ai_tracker.py <domain> <start_date> <end_date> [--output html|text|json]

Examples:
    python robots_ai_tracker.py www.amazon.in  2024-02-10 2026-02-10
    python robots_ai_tracker.py www.amazon.in  2024-02-10 2026-02-10 --output html
    python robots_ai_tracker.py www.nytimes.com 2023-01-01 2025-01-01 --output json

Notes:
    - Include www. if the site uses it (e.g. www.amazon.in not amazon.in)
    - Dates accept YYYY-MM-DD or DD-MM-YYYY
"""

import argparse
import json
import re
import sys
import time
import urllib.request
import urllib.error
import urllib.parse
import calendar
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

# ── Constants ────────────────────────────────────────────────────────────────

AI_TOKENS = [
    "GPTBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-Web",
    "PerplexityBot",
    "Google-Extended",
    "Amazonbot",
    "Bytespider",
]

CDX_API_URL     = "http://web.archive.org/cdx/search/cdx"
WAYBACK_URL     = "https://web.archive.org/web/{timestamp}/{url}"
REQUEST_DELAY   = 1.5
REQUEST_TIMEOUT = 20


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class SnapshotResult:
    month:         str
    timestamp:     str
    snapshot_date: str
    wayback_url:   str
    robots_url:    str
    token_status:  dict
    raw_snippet:   Optional[str] = None
    error:         Optional[str] = None


@dataclass
class TokenTimeline:
    token:   str
    changes: list = field(default_factory=list)


# ── Wayback CDX helpers ───────────────────────────────────────────────────────

def get_snapshot_for_month(robots_url: str, year: int, month: int) -> Optional[str]:
    """
    Find the best snapshot for a given year/month.

    Strategy:
      - Query the full calendar month (from=YYYYMM01, to=YYYYMM<last_day>)
      - Sort by timestamp ascending, take the first HTTP 200 result
      - If none with 200, fall back to any status
      - Returns a timestamp string or None
    """
    first_day = datetime(year, month, 1)
    last_day  = datetime(year, month, calendar.monthrange(year, month)[1])
    from_str  = first_day.strftime("%Y%m%d")
    to_str    = last_day.strftime("%Y%m%d")

    def _query(extra: dict) -> Optional[str]:
        params = {
            "url":    robots_url,
            "output": "json",
            "limit":  "1",
            "fl":     "timestamp,statuscode",
            "from":   from_str,
            "to":     to_str,
        }
        params.update(extra)
        url = f"{CDX_API_URL}?{urllib.parse.urlencode(params)}"
        print(f"      CDX → {url}")
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "robots-ai-tracker/1.0 (research tool)"}
            )
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
                print(f"      RAW → {raw!r}")
                if not raw:
                    return None
                data = json.loads(raw)
                rows = [r for r in data if r[0] != "timestamp"]
                if rows:
                    print(f"      HIT → {rows[0]}")
                    return rows[0][0]
                print("      MISS → no rows")
        except Exception as e:
            print(f"      ERR → {e}", file=sys.stderr)
        return None

    # Pass 1: HTTP 200 only
    ts = _query({"filter": "statuscode:200"})
    if ts:
        return ts

    # Pass 2: any status code
    print("      Retrying without status filter ...")
    return _query({})


def fetch_robots_txt(robots_url: str, timestamp: str) -> Optional[str]:
    url = WAYBACK_URL.format(timestamp=timestamp, url=robots_url)
    print(f"      FETCH → {url}")
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "robots-ai-tracker/1.0 (research tool)"}
        )
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            content = resp.read().decode("utf-8", errors="replace")
            content = re.sub(
                r"<!-- BEGIN WAYBACK TOOLBAR INSERT -->.*?<!-- END WAYBACK TOOLBAR INSERT -->",
                "", content, flags=re.DOTALL,
            )
            return content
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        print(f"      HTTP {e.code}", file=sys.stderr)
    except Exception as e:
        print(f"      FETCH ERR → {e}", file=sys.stderr)
    return None


# ── robots.txt parser ─────────────────────────────────────────────────────────

def parse_robot_permissions(content: str, tokens: list) -> tuple:
    lines  = content.splitlines()
    status = {t: "NOT_MENTIONED" for t in tokens}

    blocks             = []
    current_agents     = []
    current_directives = []
    in_block           = False

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key   = key.strip().lower()
        value = value.strip()

        if key == "user-agent":
            if in_block and current_directives:
                blocks.append({"agents": list(current_agents),
                                "directives": list(current_directives)})
                current_agents      = []
                current_directives  = []
            elif not in_block:
                current_agents     = []
                current_directives = []
            current_agents.append(value)
            in_block = True
        elif key in ("disallow", "allow") and in_block:
            current_directives.append((key, value))

    if current_agents and current_directives:
        blocks.append({"agents": current_agents, "directives": current_directives})

    def status_from(directives):
        for dtype, path in directives:
            if dtype == "disallow" and path == "/":
                return "DISALLOWED"
            if dtype == "allow"    and path == "/":
                return "ALLOWED"
            if dtype == "disallow" and path == "":
                return "ALLOWED"
        return "DISALLOWED"

    for token in tokens:
        tl       = token.lower()
        specific = None
        wildcard = None
        for block in blocks:
            al = [a.lower() for a in block["agents"]]
            if tl in al:
                specific = block["directives"]
                break
            if "*" in al and wildcard is None:
                wildcard = block["directives"]

        if specific is not None:
            status[token] = status_from(specific)
        elif wildcard is not None:
            wc = status_from(wildcard)
            status[token] = "DISALLOWED (via *)" if wc == "DISALLOWED" else "NOT_MENTIONED"

    snippet = []
    for block in blocks:
        al = [a.lower() for a in block["agents"]]
        if any(t.lower() in al for t in tokens) or "*" in al:
            for a in block["agents"]:
                snippet.append(f"User-agent: {a}")
            for dtype, path in block["directives"]:
                snippet.append(f"{dtype.capitalize()}: {path}")
            snippet.append("")

    return status, "\n".join(snippet)


# ── Monthly sampling ──────────────────────────────────────────────────────────

def generate_months(start: datetime, end: datetime) -> list:
    """Return list of (year, month) tuples covering start→end inclusive."""
    months  = []
    y, m    = start.year, start.month
    ey, em  = end.year, end.month
    while (y, m) <= (ey, em):
        months.append((y, m))
        m += 1
        if m > 12:
            m, y = 1, y + 1
    return months


# ── Timeline diff ─────────────────────────────────────────────────────────────

def build_timelines(snapshots: list, tokens: list) -> list:
    timelines   = {t: TokenTimeline(token=t) for t in tokens}
    prev_status = {}
    for snap in snapshots:
        for token in tokens:
            current = snap.token_status.get(token, "NOT_MENTIONED")
            prev    = prev_status.get(token)
            if prev is None:
                timelines[token].changes.append({
                    "month": snap.month, "snapshot_date": snap.snapshot_date,
                    "from": None, "to": current, "type": "initial",
                })
            elif current != prev:
                timelines[token].changes.append({
                    "month": snap.month, "snapshot_date": snap.snapshot_date,
                    "from": prev, "to": current, "type": "change",
                })
            prev_status[token] = current
    return list(timelines.values())


# ── Output formatters ─────────────────────────────────────────────────────────

STATUS_ICON = {
    "ALLOWED":              "✅",
    "DISALLOWED":           "❌",
    "DISALLOWED (via *)":   "🚫",
    "NOT_MENTIONED":        "➖",
}


def format_text_report(domain, snapshots, timelines, tokens):
    lines = ["=" * 72,
             f"  AI Token Tracker — {domain}",
             f"  Period: {snapshots[0].month} → {snapshots[-1].month}",
             "=" * 72,
             "\nMONTHLY SNAPSHOT TABLE",
             "-" * 72,
             f"{'Month':<10}" + "".join(f"{t[:13]:<15}" for t in tokens),
             "-" * 72]
    for snap in snapshots:
        lines.append(
            f"{snap.month:<10}" +
            "".join(f"{snap.token_status.get(t,'N/A')[:13]:<15}" for t in tokens)
        )
    lines += ["\nCHANGE LOG PER AI TOKEN", "-" * 72]
    for tl in timelines:
        lines.append(f"\n  {tl.token}")
        if not tl.changes:
            lines.append("    No data.")
            continue
        for c in tl.changes:
            icon = STATUS_ICON.get(c["to"], "?")
            if c["type"] == "initial":
                lines.append(f"    {c['month']}  Initial : {icon} {c['to']}")
            else:
                fi = STATUS_ICON.get(c["from"], "?")
                lines.append(f"    {c['month']}  Changed : {fi} {c['from']} → {icon} {c['to']}")
    lines += ["\n" + "=" * 72,
              "Legend: ✅ ALLOWED  ❌ DISALLOWED  🚫 DISALLOWED(via *)  ➖ NOT_MENTIONED",
              "=" * 72]
    return "\n".join(lines)


def format_json_report(domain, snapshots, timelines):
    return json.dumps({
        "domain": domain,
        "period": {"start": snapshots[0].month, "end": snapshots[-1].month},
        "snapshots": [
            {"month": s.month, "snapshot_date": s.snapshot_date,
             "wayback_url": s.wayback_url, "robots_url": s.robots_url,
             "token_status": s.token_status, "error": s.error}
            for s in snapshots
        ],
        "token_timelines": [
            {"token": tl.token, "changes": tl.changes} for tl in timelines
        ],
    }, indent=2)


def format_html_report(domain, snapshots, timelines, tokens):
    sc = {"ALLOWED": "allowed", "DISALLOWED": "disallowed",
          "DISALLOWED (via *)": "disallowed-wildcard", "NOT_MENTIONED": "not-mentioned"}
    sl = {"ALLOWED": "✅ Allowed", "DISALLOWED": "❌ Disallowed",
          "DISALLOWED (via *)": "🚫 Blocked (via *)", "NOT_MENTIONED": "➖ Not Mentioned"}

    rows = ""
    for snap in snapshots:
        if snap.error and snap.snapshot_date == "N/A":
            cells = f'<td colspan="{len(tokens)}" class="error-cell">{snap.error}</td>'
        else:
            cells = "".join(
                f'<td class="{sc.get(snap.token_status.get(t,""),"not-mentioned")}">'
                f'{sl.get(snap.token_status.get(t,""), snap.token_status.get(t,""))}</td>'
                for t in tokens
            )
        link = (f'<a href="{snap.wayback_url}" target="_blank">{snap.snapshot_date}</a>'
                if snap.wayback_url else snap.snapshot_date)
        rows += f"<tr><td class='month-cell'>{snap.month}</td><td class='date-cell'>{link}</td>{cells}</tr>\n"

    th    = "".join(f"<th>{t}</th>" for t in tokens)
    cards = ""
    for tl in timelines:
        if not tl.changes:
            continue
        evs = ""
        for c in tl.changes:
            if c["type"] == "initial":
                evs += (f'<div class="event initial"><span class="month">{c["month"]}</span>'
                        f'<span class="badge {sc.get(c["to"],"not-mentioned")}">{sl.get(c["to"],c["to"])}</span>'
                        f'<span class="note">Initial state</span></div>')
            else:
                evs += (f'<div class="event change"><span class="month">{c["month"]}</span>'
                        f'<span class="badge {sc.get(c["from"],"not-mentioned")}">{sl.get(c["from"],c["from"])}</span>'
                        f'<span class="arrow">→</span>'
                        f'<span class="badge {sc.get(c["to"],"not-mentioned")}">{sl.get(c["to"],c["to"])}</span></div>')
        cards += f'<div class="token-card"><h3>{tl.token}</h3><div class="events">{evs}</div></div>'

    ps = snapshots[0].month if snapshots else ""
    pe = snapshots[-1].month if snapshots else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>AI Token Tracker — {domain}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500;700&display=swap');
  *,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
  :root{{--bg:#0b0e14;--surface:#131720;--border:#1e2535;--accent:#4fffb0;--text:#e2e8f0;--muted:#64748b;
         --allowed:#10b981;--allowed-bg:#052e1c;--disallowed:#ef4444;--disallowed-bg:#300a0a;
         --wildcard:#f97316;--wildcard-bg:#2d1200;--neutral:#475569;--neutral-bg:#0f1723}}
  body{{font-family:'DM Sans',sans-serif;background:var(--bg);color:var(--text)}}
  header{{padding:3rem 2rem 2rem;border-bottom:1px solid var(--border);background:linear-gradient(135deg,#0b0e14 60%,#0d1a2a)}}
  .header-inner{{max-width:1200px;margin:0 auto}}
  .tag{{font-family:'Space Mono',monospace;font-size:.7rem;color:var(--accent);letter-spacing:.15em;text-transform:uppercase;margin-bottom:.75rem}}
  h1{{font-family:'Space Mono',monospace;font-size:clamp(1.5rem,4vw,2.5rem);font-weight:700;color:#fff;margin-bottom:.5rem}}
  h1 span{{color:var(--accent)}}
  .period{{font-size:.95rem;color:var(--muted);font-family:'Space Mono',monospace}}
  main{{max-width:1200px;margin:0 auto;padding:2rem}}
  section{{margin-bottom:3rem}}
  h2{{font-family:'Space Mono',monospace;font-size:.75rem;letter-spacing:.15em;text-transform:uppercase;color:var(--accent);margin-bottom:1.25rem;padding-bottom:.5rem;border-bottom:1px solid var(--border)}}
  .table-wrap{{overflow-x:auto;border-radius:8px;border:1px solid var(--border)}}
  table{{width:100%;border-collapse:collapse;font-size:.82rem}}
  th{{background:#0f1623;color:var(--muted);font-family:'Space Mono',monospace;font-size:.7rem;letter-spacing:.05em;padding:.75rem 1rem;text-align:left;white-space:nowrap;border-bottom:1px solid var(--border)}}
  td{{padding:.6rem 1rem;border-bottom:1px solid var(--border);white-space:nowrap;font-size:.8rem}}
  tr:last-child td{{border-bottom:none}}
  tr:hover td{{background:rgba(255,255,255,.02)}}
  .month-cell{{font-family:'Space Mono',monospace;font-weight:700;color:var(--text);font-size:.78rem}}
  .date-cell a{{color:var(--muted);text-decoration:none;font-size:.75rem}}
  .date-cell a:hover{{color:var(--accent)}}
  td.allowed{{color:var(--allowed);background:rgba(16,185,129,.05)}}
  td.disallowed{{color:var(--disallowed);background:rgba(239,68,68,.05)}}
  td.disallowed-wildcard{{color:var(--wildcard);background:rgba(249,115,22,.05)}}
  td.not-mentioned{{color:var(--neutral)}}
  td.error-cell{{color:#ff4f8b;font-style:italic}}
  .cards-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:1rem}}
  .token-card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1.25rem}}
  .token-card h3{{font-family:'Space Mono',monospace;font-size:.85rem;color:#fff;margin-bottom:1rem;padding-bottom:.5rem;border-bottom:1px solid var(--border)}}
  .events{{display:flex;flex-direction:column;gap:.5rem}}
  .event{{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap;font-size:.78rem}}
  .event .month{{font-family:'Space Mono',monospace;color:var(--muted);font-size:.72rem;min-width:5rem}}
  .badge{{padding:.2rem .55rem;border-radius:4px;font-size:.72rem;font-weight:500}}
  .badge.allowed{{background:var(--allowed-bg);color:var(--allowed)}}
  .badge.disallowed{{background:var(--disallowed-bg);color:var(--disallowed)}}
  .badge.disallowed-wildcard{{background:var(--wildcard-bg);color:var(--wildcard)}}
  .badge.not-mentioned{{background:var(--neutral-bg);color:var(--neutral)}}
  .arrow{{color:var(--muted)}}
  .note{{color:var(--muted);font-style:italic;font-size:.7rem}}
  .legend{{display:flex;gap:1.5rem;flex-wrap:wrap;font-size:.78rem;color:var(--muted);margin-top:1rem}}
  footer{{text-align:center;padding:2rem;color:var(--muted);font-size:.75rem;font-family:'Space Mono',monospace;border-top:1px solid var(--border)}}
</style>
</head>
<body>
<header><div class="header-inner">
  <p class="tag">Wayback Machine · CDX API · robots.txt</p>
  <h1>AI Token Tracker — <span>{domain}</span></h1>
  <p class="period">Period: {ps} → {pe} &nbsp;|&nbsp; Monthly snapshots</p>
</div></header>
<main>
  <section>
    <h2>Monthly Snapshot Table</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Month</th><th>Snapshot Date</th>{th}</tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
    <div class="legend">
      <span><span class="badge allowed">✅ Allowed</span></span>
      <span><span class="badge disallowed">❌ Disallowed</span></span>
      <span><span class="badge disallowed-wildcard">🚫 Blocked via *</span></span>
      <span><span class="badge not-mentioned">➖ Not Mentioned</span></span>
    </div>
  </section>
  <section>
    <h2>Change Timeline per AI Token</h2>
    <div class="cards-grid">{cards}</div>
  </section>
</main>
<footer>Generated by robots-ai-tracker · Data from the Wayback Machine CDX API</footer>
</body></html>"""


# ── Main orchestrator ─────────────────────────────────────────────────────────

def normalise_domain(raw: str) -> str:
    d = raw.strip()
    d = re.sub(r"^https?://", "", d)
    d = d.rstrip("/").lower()
    return d


def run(domain_raw: str, start: datetime, end: datetime, output_format: str = "text"):
    domain     = normalise_domain(domain_raw)
    robots_url = f"http://{domain}/robots.txt"

    print(f"\n{'='*60}")
    print(f"  Domain     : {domain}")
    print(f"  robots.txt : {robots_url}")
    print(f"  Period     : {start.date()} → {end.date()}")
    print(f"{'='*60}\n")

    months = generate_months(start, end)
    print(f"📆  {len(months)} monthly snapshots to check.\n")

    snapshots = []

    for year, month in months:
        month_label = f"{year}-{month:02d}"
        print(f"── [{month_label}]", flush=True)

        timestamp = get_snapshot_for_month(robots_url, year, month)
        time.sleep(REQUEST_DELAY)

        if not timestamp:
            print(f"     ✗ No snapshot found for this month.\n")
            snapshots.append(SnapshotResult(
                month=month_label, timestamp="", snapshot_date="N/A",
                wayback_url="", robots_url=robots_url,
                token_status={t: "NOT_MENTIONED" for t in AI_TOKENS},
                error="No snapshot found for this month",
            ))
            continue

        snap_date   = datetime.strptime(timestamp[:8], "%Y%m%d").strftime("%Y-%m-%d")
        wayback_url = WAYBACK_URL.format(timestamp=timestamp, url=robots_url)

        content = fetch_robots_txt(robots_url, timestamp)
        time.sleep(REQUEST_DELAY)

        if content is None:
            print(f"     ✗ robots.txt not retrievable.\n")
            snapshots.append(SnapshotResult(
                month=month_label, timestamp=timestamp, snapshot_date=snap_date,
                wayback_url=wayback_url, robots_url=robots_url,
                token_status={t: "NOT_MENTIONED" for t in AI_TOKENS},
                error="robots.txt not retrievable",
            ))
        else:
            token_status, snippet = parse_robot_permissions(content, AI_TOKENS)
            print(f"     ✓ {snap_date}")
            for t, s in token_status.items():
                print(f"       {STATUS_ICON.get(s,'?')} {t}: {s}")
            print()
            snapshots.append(SnapshotResult(
                month=month_label, timestamp=timestamp, snapshot_date=snap_date,
                wayback_url=wayback_url, robots_url=robots_url,
                token_status=token_status, raw_snippet=snippet,
            ))

    print("\n✅  Collection complete. Building report ...\n")
    timelines     = build_timelines(snapshots, AI_TOKENS)
    filename_base = domain.replace(".", "_")

    if output_format == "json":
        out   = format_json_report(domain, snapshots, timelines)
        fname = f"{filename_base}_ai_tokens.json"
    elif output_format == "html":
        out   = format_html_report(domain, snapshots, timelines, AI_TOKENS)
        fname = f"{filename_base}_ai_tokens.html"
    else:
        out   = format_text_report(domain, snapshots, timelines, AI_TOKENS)
        fname = f"{filename_base}_ai_tokens.txt"
        print(out)

    with open(fname, "w", encoding="utf-8") as f:
        f.write(out)
    print(f"\n💾  Report saved → {fname}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Track AI bot permissions in robots.txt via Wayback Machine CDX API.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("domain",     help="Domain, e.g. www.amazon.in")
    parser.add_argument("start_date", help="Start date: YYYY-MM-DD or DD-MM-YYYY")
    parser.add_argument("end_date",   help="End date:   YYYY-MM-DD or DD-MM-YYYY")
    parser.add_argument("--output", choices=["text","html","json"], default="text",
                        help="Output format (default: text)")
    args = parser.parse_args()

    def parse_date(s):
        for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%Y/%m/%d", "%d/%m/%Y"):
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                pass
        raise ValueError(f"Cannot parse date: {s!r}  (use YYYY-MM-DD or DD-MM-YYYY)")

    try:
        start = parse_date(args.start_date)
        end   = parse_date(args.end_date)
    except ValueError as e:
        print(f"❌  {e}", file=sys.stderr)
        sys.exit(1)

    if start > end:
        print("❌  Start date must be before end date.", file=sys.stderr)
        sys.exit(1)

    run(args.domain, start, end, args.output)


if __name__ == "__main__":
    main()
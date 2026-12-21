"""Compare this scan with the previous one, and build the trends dashboard.

Every run stores small machine-readable snapshots next to its report:
  findings_index.json  one row per finding fingerprint (source | type | resource)
  env_snapshot.json    Regions, entry points, privileged identities, external trusts, service coverage
  attack_paths.json    the paths drawn on the map
  summary.json         score, counts, and the change summary
The comparison reads those snapshots, not the old HTML, so it is exact and cheap.
"""
import html
import json
import logging

from agent import score
from agent.native_findings import resource_key

log = logging.getLogger("history")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "info": 4, "": 5}
PRIV = ("admin_privesc", "passrole_escalation", "lateral", "defense_evasion")


# ---------- snapshots of the current run ----------

def findings_index(prowler: list[dict], native: list[dict]) -> list[dict]:
    rows = {}
    for f in prowler:
        if f.get("status") == "FAIL":
            src, typ = "prowler", f.get("check_id") or ""
            k = f"{src}|{typ}|{resource_key(f.get('resource') or '')}|{f.get('region') or ''}"
            rows[k] = {"k": k, "source": src, "type": typ, "title": f.get("title") or typ,
                       "severity": f.get("severity") or "", "resource": f.get("resource") or "",
                       "region": f.get("region") or ""}
    for f in native:
        src, typ = f["source"], f.get("type") or ""
        k = f"{src}|{typ}|{resource_key(str(f.get('resource') or ''))}|{f.get('region') or ''}"
        rows[k] = {"k": k, "source": src, "type": typ, "title": f.get("title") or typ,
                   "severity": f.get("severity") or "", "resource": str(f.get("resource") or ""),
                   "region": f.get("region") or ""}
    return list(rows.values())


def env_snapshot(facts: dict, iam_sim: list[dict], coverage: list[dict], paths: list[dict]) -> dict:
    entries = {}
    for p in paths or []:
        for h in p.get("hops", []):
            if h.get("layer") == "entry":
                entries[h.get("id") or h.get("label")] = {"label": h.get("label"), "kind": h.get("kind"),
                                                          "severity": p.get("severity")}
    priv = sorted(r["arn"] for r in iam_sim if not r.get("expected")
                  and any(g in (r.get("allowed") or {}) for g in PRIV))
    trusts = sorted({f"{r['arn']} <- {t.get('principal')}" for r in iam_sim for t in r.get("external_trust", [])})
    services_off = sorted(f"{c['source']}@{c['region']}" for c in coverage if c.get("status") != "ok")
    return {"regions": sorted(facts.get("regions", [])), "entry_points": entries,
            "privileged_identities": priv, "principals": len(iam_sim),
            "external_trusts": trusts, "services_off": services_off}


# ---------- previous run from S3 ----------

def _get(s3, bucket, key, default=None):
    try:
        return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    except Exception:  # noqa: BLE001
        return default


def run_ids(s3, bucket: str, account: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"reports/{account}/", Delimiter="/"):
        ids += [c["Prefix"].rstrip("/").rsplit("/", 1)[-1] for c in page.get("CommonPrefixes", [])]
    return sorted(ids)


def load_previous(s3, bucket: str, account: str, current_run: str) -> dict | None:
    for rid in reversed([r for r in run_ids(s3, bucket, account) if r < current_run]):
        base = f"reports/{account}/{rid}/"
        summ = _get(s3, bucket, base + "summary.json")
        if not summ or summ.get("status") not in ("COMPLETED", "PARTIAL"):
            continue
        if "security_readiness" in summ and summ["security_readiness"] is None:
            continue  # not scored: nothing to compare with
        return {"run_id": rid, "summary": summ,
                "findings": _get(s3, bucket, base + "findings_index.json"),
                "env": _get(s3, bucket, base + "env_snapshot.json"),
                "paths": _get(s3, bucket, base + "attack_paths.json", [])}
    return None


def load_all_summaries(s3, bucket: str, account: str) -> list[dict]:
    out = []
    for rid in run_ids(s3, bucket, account):
        s = _get(s3, bucket, f"reports/{account}/{rid}/summary.json")
        if s:
            out.append({**s, "run_id": rid})
    return out


# ---------- comparison ----------

def _path_sig(p: dict) -> str:
    return " > ".join(str(h.get("id") or h.get("label")) for h in p.get("hops", []))


def _sev_counts(rows):
    out = {}
    for r in rows:
        out[r["severity"]] = out.get(r["severity"], 0) + 1
    return out


def compare(prev: dict | None, cur: dict) -> dict:
    """cur: {"run_id", "summary", "findings", "env", "paths"} for this run."""
    if not prev:
        return {"first_scan": True}
    ps, cs = prev["summary"], cur["summary"]
    p_score = ps.get("security_readiness")
    if p_score is None:
        p_score = score.compute(ps, prev.get("paths") or [])["score"]
    c_sc = score.compute(cs, cur.get("paths") or [])
    prev_parts = {p["name"]: p["points"] for p in ps.get("score_parts", [])}
    parts = [{"name": p["name"], "max": p["max"], "before": prev_parts.get(p["name"]), "after": p["points"]}
             for p in c_sc["parts"]]
    counts = {k: {"before": ps.get(k), "after": cs.get(k)} for k in
              ("critical", "high", "medium", "low", "critical_paths", "readiness_score")}

    out = {"first_scan": False, "previous_run": prev["run_id"],
           "previous_date": (ps.get("facts") or {}).get("date", prev["run_id"][:8]),
           "score": {"before": p_score, "after": c_sc["score"], "delta": c_sc["score"] - p_score,
                     "grade_before": ps.get("grade"), "grade_after": c_sc["grade"]},
           "parts": parts, "counts": counts,
           "compromise": {"before": bool(ps.get("compromise_signs")), "after": bool(cs.get("compromise_signs"))}}

    if prev.get("findings") is not None:
        pf = {r["k"]: r for r in prev["findings"]}
        cf = {r["k"]: r for r in cur["findings"]}
        new = sorted((cf[k] for k in cf.keys() - pf.keys()), key=lambda r: SEV_ORDER.get(r["severity"], 5))
        fixed = sorted((pf[k] for k in pf.keys() - cf.keys()), key=lambda r: SEV_ORDER.get(r["severity"], 5))
        worse = [{**cf[k], "before": pf[k]["severity"]} for k in cf.keys() & pf.keys()
                 if SEV_ORDER.get(cf[k]["severity"], 5) < SEV_ORDER.get(pf[k]["severity"], 5)]
        out["findings"] = {"new": new, "fixed": fixed, "worse": worse, "unchanged": len(cf.keys() & pf.keys()),
                           "new_by_sev": _sev_counts(new), "fixed_by_sev": _sev_counts(fixed)}
    else:
        out["findings"] = None

    pp = {_path_sig(p): p for p in prev.get("paths") or []}
    cp = {_path_sig(p): p for p in cur.get("paths") or []}
    out["paths"] = {
        "opened": [cp[k] for k in cp.keys() - pp.keys()],
        "closed": [pp[k] for k in pp.keys() - cp.keys()],
        "changed": [{"title": cp[k].get("title"), "before": pp[k]["severity"], "after": cp[k]["severity"]}
                    for k in cp.keys() & pp.keys() if cp[k]["severity"] != pp[k]["severity"]],
    }

    pe, ce = prev.get("env") or {}, cur.get("env") or {}
    def setdiff(key):
        a, b = set(pe.get(key) or []), set(ce.get(key) or [])
        return {"added": sorted(b - a), "removed": sorted(a - b)}
    out["environment"] = {
        "known": bool(pe),
        "regions": setdiff("regions"),
        "entry_points": {"added": [{"id": k, **v} for k, v in (ce.get("entry_points") or {}).items()
                                   if k not in (pe.get("entry_points") or {})],
                         "removed": [{"id": k, **v} for k, v in (pe.get("entry_points") or {}).items()
                                     if k not in (ce.get("entry_points") or {})]},
        "privileged_identities": setdiff("privileged_identities"),
        "external_trusts": setdiff("external_trusts"),
        "services_off": setdiff("services_off"),
        "principals": {"before": pe.get("principals"), "after": ce.get("principals")},
    }
    out["verdict"] = verdict(out)
    return out


def verdict(d: dict) -> dict:
    delta = d["score"]["delta"]
    f = d.get("findings") or {}
    nb, fb = f.get("new_by_sev", {}), f.get("fixed_by_sev", {})
    new_bad = nb.get("critical", 0) + nb.get("high", 0)
    fixed_bad = fb.get("critical", 0) + fb.get("high", 0)
    reasons = []
    for p in d["parts"]:
        if p["before"] is not None and abs(p["after"] - p["before"]) >= 1:
            reasons.append(f"{p['name']}: {p['before']:g} → {p['after']:g} of {p['max']}")
    if fixed_bad:
        reasons.append(f"{fixed_bad} critical/high findings fixed")
    if new_bad:
        reasons.append(f"{new_bad} new critical/high findings")
    po, pc = len(d["paths"]["opened"]), len(d["paths"]["closed"])
    if pc:
        reasons.append(f"{pc} attack paths closed")
    if po:
        reasons.append(f"{po} new attack paths")
    if d["compromise"]["after"] and not d["compromise"]["before"]:
        reasons.append("new signs of compromise")
    if delta >= 3 or (delta >= 0 and fixed_bad > new_bad and not d["compromise"]["after"]):
        word, color = "Improved", "#2e7d32"
    elif delta <= -3 or new_bad > fixed_bad or (d["compromise"]["after"] and not d["compromise"]["before"]):
        word, color = "Worse", "#b00020"
    else:
        word, color = "About the same", "#5f6b7a"
    return {"word": word, "color": color, "reasons": reasons}


def brief(d: dict, limit: int = 25) -> dict:
    """Short version for the agent tool."""
    if d.get("first_scan"):
        return {"first_scan": True, "note": "No earlier scan of this account. Say so in section 12."}
    f = d.get("findings") or {}
    trim = lambda rows: [{k: r.get(k) for k in ("severity", "source", "type", "title", "resource", "region", "before")}
                         for r in rows[:limit]]
    return {**{k: d[k] for k in ("previous_run", "previous_date", "score", "parts", "counts", "compromise", "verdict")},
            "findings": None if not f else {"new_count": len(f["new"]), "fixed_count": len(f["fixed"]),
                                            "worse_count": len(f["worse"]), "unchanged": f["unchanged"],
                                            "new_by_sev": f["new_by_sev"], "fixed_by_sev": f["fixed_by_sev"],
                                            "new": trim(f["new"]), "fixed": trim(f["fixed"]), "worse": trim(f["worse"])},
            "paths": {"opened": [{"severity": p["severity"], "title": p.get("title")} for p in d["paths"]["opened"]],
                      "closed": [{"severity": p["severity"], "title": p.get("title")} for p in d["paths"]["closed"]],
                      "changed": d["paths"]["changed"]},
            "environment": d["environment"]}


# ---------- HTML ----------

def _arrow(before, after, higher_is_better=True):
    if before is None or after is None:
        return ""
    if after == before:
        return "<span style='color:#5f6b7a'>=</span>"
    good = (after > before) == higher_is_better
    return f"<span style='color:{'#2e7d32' if good else '#b00020'};font-weight:700'>{'▲' if after > before else '▼'}</span>"


def render_changes(d: dict) -> str:
    e = html.escape
    if not d or d.get("first_scan"):
        return ("<p>This is the first scan of this account, so there is nothing to compare yet. "
                "The next scan will show what changed, and whether the score went up or down.</p>")
    v, s = d["verdict"], d["score"]
    head = (f"<div style='border-left:6px solid {v['color']};padding:8px 14px;background:#f6f7f9;margin:8px 0'>"
            f"<div style='font-size:20px;font-weight:700;color:{v['color']}'>{e(v['word'])} since the last scan</div>"
            f"<div>Security Readiness Score <b>{s['before']}</b> → <b>{s['after']}</b> "
            f"({'+' if s['delta'] >= 0 else ''}{s['delta']}) {_arrow(s['before'], s['after'])} · "
            f"compared with the scan of {e(str(d['previous_date']))} (run {e(d['previous_run'])})</div>"
            + (f"<ul>{''.join('<li>' + e(r) + '</li>' for r in v['reasons'])}</ul>" if v["reasons"] else "")
            + "</div>")
    labels = {"critical": ("Critical findings", False), "high": ("High findings", False),
              "medium": ("Medium findings", False), "low": ("Low findings", False),
              "critical_paths": ("Critical attack paths", False), "readiness_score": ("Incident readiness (of 15)", True)}
    rows = "".join(f"<tr><td>{lab}</td><td>{'' if c['before'] is None else c['before']}</td>"
                   f"<td>{'' if c['after'] is None else c['after']}</td><td>{_arrow(c['before'], c['after'], hib)}</td></tr>"
                   for k, (lab, hib) in labels.items() for c in [d["counts"][k]])
    rows += "".join(f"<tr><td>Score: {e(p['name'])} (of {p['max']})</td><td>{'' if p['before'] is None else p['before']}</td>"
                    f"<td>{p['after']}</td><td>{_arrow(p['before'], p['after'])}</td></tr>" for p in d["parts"])
    table = f"<table style='width:auto'><tr><th>Measure</th><th>Last scan</th><th>This scan</th><th></th></tr>{rows}</table>"

    def flist(title, items, extra=""):
        if not items:
            return f"<p><b>{title}:</b> none.</p>"
        lis = "".join(f"<tr><td><span class='sev {e(r['severity'])}'>{e(r['severity'])}</span>"
                      + (f" (was {e(r['before'])})" if r.get("before") else "")
                      + f"</td><td>{e(r['source'])}</td><td>{e(r['title'][:120])}</td><td><code>{e(r['resource'][:120])}</code></td>"
                        f"<td>{e(r['region'])}</td></tr>" for r in items[:300])
        more = f"<p>…and {len(items) - 300} more in changes.json</p>" if len(items) > 300 else ""
        return (f"<details{' open' if extra else ''}><summary><b>{title}: {len(items)}</b></summary><table><tr><th>Severity</th>"
                f"<th>Source</th><th>Finding</th><th>Resource</th><th>Region</th></tr>{lis}</table>{more}</details>")

    f = d.get("findings")
    if f is None:
        fhtml = "<p>The last scan did not save a findings snapshot, so findings cannot be compared one by one.</p>"
    else:
        fhtml = (flist("Fixed since last scan", f["fixed"], "open") + flist("New since last scan", f["new"], "open")
                 + flist("Got worse", f["worse"]) + f"<p>Unchanged: {f['unchanged']} findings.</p>")
    pths = d["paths"]
    def plist(items):
        return "".join(f"<li><span class='sev {e(p['severity'])}'>{e(p['severity'])}</span> {e(p.get('title') or '')}</li>" for p in items)
    phtml = (f"<h3>Attack paths</h3><p>Closed: {len(pths['closed'])} · New: {len(pths['opened'])} · Severity changed: {len(pths['changed'])}</p>"
             + (f"<p>Closed</p><ul>{plist(pths['closed'])}</ul>" if pths["closed"] else "")
             + (f"<p>New</p><ul>{plist(pths['opened'])}</ul>" if pths["opened"] else "")
             + ("<ul>" + "".join(f"<li>{e(c['title'] or '')}: {e(c['before'])} → {e(c['after'])}</li>" for c in pths["changed"]) + "</ul>"
                if pths["changed"] else ""))
    env = d["environment"]
    if not env["known"]:
        ehtml = "<p>The last scan did not save an environment snapshot.</p>"
    else:
        def erow(name, dd, fmt=lambda x: x):
            if not dd["added"] and not dd["removed"]:
                return f"<tr><td>{name}</td><td colspan='2'>no change</td></tr>"
            a = "<br>".join(e(str(fmt(x))) for x in dd["added"][:40]) or "–"
            r = "<br>".join(e(str(fmt(x))) for x in dd["removed"][:40]) or "–"
            return f"<tr><td>{name}</td><td>{a}</td><td>{r}</td></tr>"
        ep = lambda x: f"{x.get('label')} ({x.get('kind') or ''})"
        ehtml = ("<table><tr><th>What</th><th>Added</th><th>Removed</th></tr>"
                 + erow("Regions in use", env["regions"])
                 + erow("Internet entry points", env["entry_points"], ep)
                 + erow("Privileged identities (can escalate, move or hide)", env["privileged_identities"])
                 + erow("Roles trusted from outside the account", env["external_trusts"])
                 + erow("Security services off or failing", env["services_off"])
                 + f"<tr><td>Roles and users</td><td colspan='2'>{env['principals']['before']} → {env['principals']['after']}</td></tr>"
                 + "</table>")
    return (head + table + "<h3>Findings</h3>" + fhtml + phtml
            + "<h3>Changes in the environment</h3>" + ehtml)


def _chart(points: list[tuple[str, float | None]], color: str, ymax: float, title: str, w=520, h=170) -> str:
    e = html.escape
    pts = [(i, v) for i, (_, v) in enumerate(points) if isinstance(v, (int, float))]
    n = max(len(points) - 1, 1)
    X = lambda i: 40 + i * (w - 60) / n
    Y = lambda v: h - 30 - (v / ymax if ymax else 0) * (h - 60)
    grid = "".join(f"<line x1='40' x2='{w - 20}' y1='{Y(g):.1f}' y2='{Y(g):.1f}' stroke='#e6e9ee'/>"
                   f"<text x='34' y='{Y(g) + 4:.1f}' text-anchor='end' font-size='10' fill='#5f6b7a'>{g:g}</text>"
                   for g in (0, ymax / 2, ymax))
    line = " ".join(f"{X(i):.1f},{Y(v):.1f}" for i, v in pts)
    dots = "".join(f"<circle cx='{X(i):.1f}' cy='{Y(v):.1f}' r='3.5' fill='{color}'><title>{e(points[i][0])}: {v:g}</title></circle>"
                   for i, v in pts)
    step = max(1, len(points) // 6)
    xl = "".join(f"<text x='{X(i):.1f}' y='{h - 10}' text-anchor='middle' font-size='10' fill='#5f6b7a'>{e(lab[:10])}</text>"
                 for i, (lab, _) in enumerate(points) if i % step == 0 or i == len(points) - 1)
    return (f"<div style='display:inline-block;margin:6px 12px 6px 0;vertical-align:top'><b>{e(title)}</b><br>"
            f"<svg viewBox='0 0 {w} {h}' width='{w}' height='{h}' style='max-width:100%'>{grid}"
            f"<polyline points='{line}' fill='none' stroke='{color}' stroke-width='2.5'/>{dots}{xl}</svg></div>")


def _mins(r):
    s = (r.get("run_stats") or {}).get("total_seconds")
    return "" if s is None else f"{round(s / 60)} min"


def _usd(r):
    c = ((r.get("run_stats") or {}).get("cost") or {}).get("total_usd")
    return "" if c is None else f"${c:,.2f}"


def render_dashboard(account: str, alias: str, runs: list[dict], bucket: str, region: str) -> str:
    """Trends across every scan of one account. Links are relative, so the folder works offline too."""
    from agent.report import CSS
    e = html.escape
    runs = [r for r in runs if r.get("status") in ("COMPLETED", "PARTIAL")
            and isinstance(r.get("security_readiness"), (int, float))]
    if not runs:
        return ""
    lab = lambda r: (r.get("facts") or {}).get("date") or r["run_id"][:8]
    last, first = runs[-1], runs[0]
    charts = (
        _chart([(lab(r), r.get("security_readiness")) for r in runs], "#232f3e", 100, "Security Readiness Score (higher is better)")
        + _chart([(lab(r), r.get("critical_paths")) for r in runs], "#b00020",
                 max([r.get("critical_paths") or 0 for r in runs] + [1]), "Critical attack paths (lower is better)")
        + _chart([(lab(r), (r.get("critical") or 0) + (r.get("high") or 0)) for r in runs], "#e65100",
                 max([(r.get("critical") or 0) + (r.get("high") or 0) for r in runs] + [1]), "Critical + high findings (lower is better)")
        + _chart([(lab(r), r.get("readiness_score") if isinstance(r.get("readiness_score"), int) and r["readiness_score"] >= 0 else None)
                  for r in runs], "#2e7d32", 15, "Incident readiness checklist (of 15, higher is better)"))
    rows = ""
    for r in reversed(runs):
        ch = r.get("changes") or {}
        delta = ch.get("score_delta")
        link = f"{e(r['run_id'])}/report.html"
        con = f"https://s3.console.aws.amazon.com/s3/object/{bucket}?prefix=reports/{account}/{r['run_id']}/report.html&region={region}"
        rows += (f"<tr><td>{e(lab(r))}</td><td><b>{'' if r.get('security_readiness') is None else r['security_readiness']}</b> {e(r.get('grade') or '')}</td>"
                 f"<td>{'' if delta is None else ('+' if delta >= 0 else '') + str(delta)}</td>"
                 f"<td>{e(ch.get('verdict', 'first scan' if not ch else ''))}</td>"
                 f"<td>{r.get('critical_paths', '')}</td><td>{r.get('critical', '')}</td><td>{r.get('high', '')}</td>"
                 f"<td>{ch.get('fixed', '')}</td><td>{ch.get('new', '')}</td>"
                 f"<td>{'YES' if r.get('compromise_signs') else ''}</td>"
                 f"<td>{_mins(r)}</td><td>{_usd(r)}</td>"
                 f"<td><a href='{link}'>report</a> · <a href='{e(con)}'>console</a></td></tr>")
    trend = (last.get("security_readiness") or 0) - (first.get("security_readiness") or 0)
    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
    return f"""<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content="{csp}">
<title>CONFIDENTIAL - Security trends {e(account)}</title><style>{CSS}</style></head><body><main>
<p><span class="conf">CONFIDENTIAL</span> &nbsp; read-only scans</p>
<h1>Security trends: {e(account)} {('(' + e(alias) + ')') if alias else ''}</h1>
<p>{len(runs)} scans from {e(lab(first))} to {e(lab(last))}. Latest score <b>{last.get('security_readiness', '–')}</b>
({e(last.get('grade', ''))}), {('up ' + str(trend)) if trend > 0 else ('down ' + str(-trend)) if trend < 0 else 'no change'}
since the first scan.</p>
{charts}
<h2>Every scan</h2>
<table><tr><th>Date</th><th>Score</th><th>Change</th><th>Verdict</th><th>Critical paths</th><th>Critical</th><th>High</th>
<th>Fixed</th><th>New</th><th>Compromise</th><th>Time</th><th>Approx. cost</th><th>Open</th></tr>{rows}</table>
<p>Total approx. cost of these {len(runs)} scans: <b>${sum(((r.get('run_stats') or {}).get('cost') or {}).get('total_usd') or 0 for r in runs):,.2f}</b>
(AWS list prices; your bill is the true cost).</p>
<h2>How to read this page</h2>
<ul><li><b>Security Readiness Score</b> (0-100) shows how ready the account is for a future attack. It is the same formula every time,
so a change means the account changed.</li>
<li><b>Fixed</b> and <b>New</b> count findings that disappeared or appeared since the scan before.</li>
<li>Open any scan's report for the details. The "report" link works when this folder is downloaded; the "console" link opens it in S3.</li></ul>
</main></body></html>"""

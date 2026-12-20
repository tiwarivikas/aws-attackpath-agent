"""Plain-text report emails for SNS, with colour emojis for severity.

SNS email is plain text only, but UTF-8 bodies keep emojis, which every mail client shows
in colour. The SNS Subject must be ASCII, so the subject uses words, not emojis.
"""
DOT = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪", "informational": "⚪"}
GRADE_DOT = {"A": "🟢", "B": "🟢", "C": "🟡", "D": "🟠", "F": "🔴"}
LINE = "─" * 46
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}


def _level(s: dict, sc: dict) -> str:
    if s.get("compromise_signs") or (s.get("critical_paths") or 0) > 0 or (s.get("critical") or 0) > 0:
        return "critical"
    if (s.get("high") or 0) > 0 or sc["grade"] in ("D", "F"):
        return "high"
    if sc["grade"] == "C":
        return "medium"
    return "low"


def subject(acct: str, s: dict, sc: dict, status: str) -> str:
    if not sc.get("scored", True):
        return f"[AttackPath] {status}: {acct} scan did not finish, not scored"[:99]
    lvl = _level(s, sc).upper()
    head = "COMPROMISE SIGNS" if s.get("compromise_signs") else lvl
    text = (f"[AttackPath] {head}: {acct} readiness {sc['score']}/100 ({sc['grade']}), "
            f"{s.get('critical_paths', 0) or 0} critical paths")
    if status != "COMPLETED":
        text = f"[AttackPath] {status}: {acct} readiness {sc['score']}/100"
    return text.encode("ascii", "ignore").decode()[:99]


def body(acct: str, alias: str, run_id: str, status: str, error: str, s: dict, sc: dict,
         change: dict, paths: list[dict], findex: list[dict], stats: dict, links: dict) -> str:
    if not sc.get("scored", True):
        return "\n".join([
            f"⚪ {status}   The scan of {acct} {('(' + alias + ')') if alias else ''} did not finish",
            LINE, f"Run     {run_id}", f"Reason  {error[:400] or 'see the log'}", "",
            "No score this time. Scanner results that did finish are in the report.",
            f"📄 Report: {links['report']}", "",
            "Fix the cause, then start a new scan with ./run-now.sh."])
    lvl = _level(s, sc)
    trend = ""
    if change:
        d = change["score_delta"]
        trend = f"{'▲ +' + str(d) if d > 0 else '▼ ' + str(d) if d < 0 else '= no change'} since last scan ({change['verdict']})"
    else:
        trend = "  (first scan)"
    ready = s.get("readiness_score")
    out = [
        f"{DOT[lvl]} {lvl.upper()}   Security Readiness {sc['score']}/100 {GRADE_DOT.get(sc['grade'], '')} {sc['grade']} {sc['label']}",
        f"{trend.strip()}",
        LINE,
        f"Account   {acct} {('(' + alias + ')') if alias else ''}",
        f"Run       {run_id}   Status: {status}" + (f" ({error[:150]})" if error else ""),
        "",
    ]
    if s.get("compromise_signs"):
        out += ["⚠️  SIGNS OF AN EXISTING COMPROMISE. Read section 2 of the report first.", ""]
    out += [
        f"Critical attack paths   {s.get('critical_paths', 0) or 0}",
        f"{DOT['critical']} Critical {s.get('critical', 0) or 0}   {DOT['high']} High {s.get('high', 0) or 0}   "
        f"{DOT['medium']} Medium {s.get('medium', 0) or 0}   {DOT['low']} Low {s.get('low', 0) or 0}",
        f"Incident readiness      {str(ready) + '/15' if isinstance(ready, int) and ready >= 0 else '-'}",
    ]
    if change:
        out.append(f"Since last scan         ✅ {change['fixed']} fixed   🆕 {change['new']} new")
    out.append("")

    worst = sorted([p for p in paths or [] if p.get("severity") in ("critical", "high")],
                   key=lambda p: SEV_ORDER.get(p["severity"], 9))[:5]
    items = [(p["severity"], p.get("title", "")) for p in worst]
    if len(items) < 5:
        extra = sorted([f for f in findex or [] if f.get("severity") in ("critical", "high")],
                       key=lambda f: SEV_ORDER.get(f["severity"], 9))
        seen = {t for _, t in items}
        for f in extra:
            t = f"{f.get('title') or f.get('type')} ({str(f.get('resource') or '')[-50:]})"
            if t not in seen:
                items.append((f["severity"], t))
                seen.add(t)
            if len(items) >= 5:
                break
    if items:
        out.append("Fix first")
        out += [f" {i}. {DOT.get(sev, '⚪')} {t[:110]}" for i, (sev, t) in enumerate(items, 1)]
        out.append("")
    if s.get("headline"):
        out += [s["headline"], ""]
    out += [
        LINE,
        "📄 Report (sign in to the AWS console first):",
        f"   {links['report']}",
        "📈 Trends across scans:",
        f"   {links['dashboard']}",
        "",
    ]
    if stats:
        u, c = stats.get("usage") or {}, stats.get("cost") or {}
        out.append(f"⏱  {round((stats.get('total_seconds') or 0) / 60)} min · Bedrock {u.get('input', 0):,} in / "
                   f"{u.get('output', 0):,} out tokens · approx. ${c.get('total_usd', 0):,.2f}")
    if links.get("prompt"):
        out.append(f"Prompt used: {links['prompt']}")
    out += ["", "Read-only scan. Nothing in the account was changed.",
            f"Legend: {DOT['critical']} critical  {DOT['high']} high  {DOT['medium']} medium  {DOT['low']} low  ✅ fixed  🆕 new"]
    return "\n".join(out)


def org_body(run_id: str, accounts: dict, paths: list[dict], skipped: int, links: dict) -> tuple[str, str]:
    scores = [(a["summary"].get("security_readiness"), aid, a) for aid, a in accounts.items()
              if isinstance(a.get("summary", {}).get("security_readiness"), int)]
    avg = round(sum(v for v, _, _ in scores) / len(scores)) if scores else None
    crit = sum((a["summary"].get("critical_paths") or 0) for a in accounts.values())
    threats = [aid for aid, a in accounts.items() if a["summary"].get("compromise_signs")]
    xcrit = sum(1 for p in paths if p["risk"] == "critical")
    lvl = "critical" if threats or crit or xcrit else "high" if (avg or 0) < 55 else "medium" if (avg or 0) < 70 else "low"
    subj = (f"[AttackPath] Organization {lvl.upper()}: avg readiness {avg if avg is not None else '-'}/100, "
            f"{crit} critical paths in {len(accounts)} accounts").encode("ascii", "ignore").decode()[:99]
    out = [f"{DOT[lvl]} {lvl.upper()}   Organization average readiness {avg if avg is not None else '-'}/100",
           LINE, f"Run {run_id}: {len(accounts)} accounts scanned, {skipped} skipped", ""]
    if threats:
        out += [f"⚠️  Signs of compromise in: {', '.join(threats)}", ""]
    out += [f"Critical attack paths   {crit}", f"Cross-account paths     {len(paths)} ({DOT['critical']} {xcrit} critical)", "",
            "Weakest accounts"]
    for v, aid, a in sorted(scores)[:8]:
        g = a["summary"].get("grade", "")
        ch = (a["summary"].get("changes") or {}).get("score_delta")
        t = "" if ch is None else (f" ▲ +{ch}" if ch > 0 else f" ▼ {ch}" if ch < 0 else " =")
        out.append(f" {GRADE_DOT.get(g, '⚪')} {aid} {a.get('name', '')[:24]:<24} {v:>3}/100 {g}{t}")
    missing = [aid for aid, a in accounts.items() if a["summary"].get("status") != "COMPLETED"]
    if missing:
        out += ["", f"No complete report: {', '.join(missing)}"]
    out += ["", LINE, "📄 Organization summary:", f"   {links['report']}", "📈 Trends:", f"   {links['dashboard']}",
            "", "Read-only scan. Nothing in any account was changed."]
    return subj, "\n".join(out)

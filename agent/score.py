"""Security Readiness Score: how ready the account is for a future cyber attack, 0-100.

Computed in code from the agent's results, so the same results always give the same
score, and the report shows how it was built:

  Readiness controls  40  incident readiness checklist, passed / 15 x 40
  Attack paths        35  minus 12 per critical path, 4 per high path
  Findings            15  minus 2 per critical finding, 0.5 per high finding
  No active threats   10  0 if there are signs of an existing compromise
"""
import html

GRADES = [(85, "A", "Strong", "#2e7d32"), (70, "B", "Good", "#689f38"), (55, "C", "Fair", "#c99700"),
          (40, "D", "Weak", "#e65100"), (0, "F", "Critical", "#b00020")]


def compute(summary: dict, paths: list[dict]) -> dict:
    s = summary or {}
    ready = s.get("readiness_score")
    ready = ready if isinstance(ready, int) and 0 <= ready <= 15 else 0
    crit_paths = sum(1 for p in paths or [] if p.get("severity") == "critical")
    high_paths = sum(1 for p in paths or [] if p.get("severity") == "high")
    if not paths:  # fall back to the agent's own count
        crit_paths = int(s.get("critical_paths") or 0)
    parts = [
        ("Readiness controls", 40, round(ready / 15 * 40, 1), f"{ready}/15 checklist items pass"),
        ("Attack paths", 35, max(0.0, 35 - 12 * crit_paths - 4 * high_paths),
         f"{crit_paths} critical, {high_paths} high paths"),
        ("Findings", 15, max(0.0, 15 - 2 * int(s.get("critical") or 0) - 0.5 * int(s.get("high") or 0)),
         f"{s.get('critical') or 0} critical, {s.get('high') or 0} high findings"),
        ("No active threats", 10, 0.0 if s.get("compromise_signs") else 10.0,
         "signs of compromise found" if s.get("compromise_signs") else "no signs of compromise"),
    ]
    total = int(round(sum(p[2] for p in parts)))
    grade = next(g for g in GRADES if total >= g[0])
    scored = "critical" in s or "readiness_score" in s  # set_summary ran
    return {"score": total, "grade": grade[1], "label": grade[2], "color": grade[3], "scored": scored,
            "parts": [{"name": n, "max": m, "points": round(v, 1), "why": w} for n, m, v, w in parts],
            "readiness_scored": isinstance(s.get("readiness_score"), int) and s["readiness_score"] >= 0}


def render(sc: dict) -> str:
    e = html.escape
    if not sc.get("scored", True):
        return ("<div style='border:2px solid #9aa5b1;border-radius:10px;padding:14px 20px;margin:14px 0'>"
                "<div style='font-size:13px;color:#5f6b7a;text-transform:uppercase'>Security Readiness Score</div>"
                "<div style='font-size:24px;font-weight:700;color:#5f6b7a'>Not scored</div>"
                "<p>The AI analysis did not finish in this run, so there is no score. Scanner results are in "
                "section 9; the reason is in the run status above.</p></div>")
    r, c = 54, 2 * 3.14159 * 54
    dash = c * sc["score"] / 100
    ring = (f'<svg viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="Security Readiness Score '
            f'{sc["score"]} of 100">'
            f'<circle cx="70" cy="70" r="{r}" fill="none" stroke="#e6e9ee" stroke-width="14"/>'
            f'<circle cx="70" cy="70" r="{r}" fill="none" stroke="{sc["color"]}" stroke-width="14" '
            f'stroke-dasharray="{dash:.1f} {c:.1f}" stroke-linecap="round" transform="rotate(-90 70 70)"/>'
            f'<text x="70" y="70" text-anchor="middle" font-size="34" font-weight="700" fill="#1b1f24">{sc["score"]}</text>'
            f'<text x="70" y="92" text-anchor="middle" font-size="12" fill="#5f6b7a">of 100</text></svg>')
    bars = "".join(
        f'<tr><td>{e(p["name"])}</td><td style="width:220px"><div style="background:#e6e9ee;border-radius:4px;height:10px">'
        f'<div style="width:{p["points"] / p["max"] * 100:.0f}%;background:{sc["color"]};height:10px;border-radius:4px"></div>'
        f'</div></td><td>{p["points"]:g} / {p["max"]}</td><td>{e(p["why"])}</td></tr>' for p in sc["parts"])
    note = "" if sc["readiness_scored"] else "<p><i>The readiness checklist was not scored in this run, so it counts as 0.</i></p>"
    return (f'<div style="display:flex;gap:24px;align-items:center;border:2px solid {sc["color"]};border-radius:10px;'
            f'padding:14px 20px;margin:14px 0">{ring}<div style="flex:1">'
            f'<div style="font-size:13px;color:#5f6b7a;text-transform:uppercase;letter-spacing:.06em">Security Readiness Score</div>'
            f'<div style="font-size:24px;font-weight:700;color:{sc["color"]}">{sc["grade"]} · {e(sc["label"])}</div>'
            f'<p style="margin:4px 0 8px">How ready this account is for a future cyber attack: how hard it is to break in, '
            f'how far an attacker could get, and how fast you would see it.</p>'
            f'<table style="width:auto;font-size:12px">{bars}</table>{note}</div></div>')

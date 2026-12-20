"""Attack path flow diagram: inline SVG, no scripts, works offline and in print.

Columns, left to right:
  Internet -> Entry point -> Foothold (compute) -> Identity -> Reach (data, admin, accounts) -> Way out
Each path the agent records is one colored line through the columns. Paths share nodes, so
a role or database that many paths reach stands out. Line and node colors follow severity.
Hover shows full names (SVG <title>); clicking a path jumps to its row in section 3.
"""
import html

LAYERS = [
    ("internet", "Internet"),
    ("entry", "Entry point"),
    ("compute", "Foothold"),
    ("identity", "Identity"),
    ("target", "Reach"),
    ("egress", "Way out"),
]
SEV = {  # color, stroke width, draw order (low first so critical is on top)
    "critical": ("#b00020", 4.5, 4), "high": ("#e65100", 3.5, 3), "medium": ("#c99700", 2.5, 2),
    "low": ("#4a6a8a", 2, 1), "info": ("#9aa5b1", 1.5, 0),
}
COL_W, BOX_W, BOX_H, ROW_H, TOP, MAX_ROWS = 190, 160, 34, 48, 56, 14


def _short(text: str, n: int = 24) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def render(paths: list[dict]) -> str:
    if not paths:
        return ""
    e = html.escape
    layer_ix = {k: i for i, (k, _) in enumerate(LAYERS)}
    order = sorted(paths, key=lambda p: -SEV.get(p.get("severity"), SEV["info"])[2])

    # Place nodes: per column, worst severity first, de-duplicated by id.
    cols: dict[int, list[str]] = {i: [] for i in range(len(LAYERS))}
    node: dict[tuple, dict] = {}
    for p in order:
        for h in p["hops"]:
            ci = layer_ix.get(h.get("layer"))
            if ci is None:
                continue
            key = (ci, h.get("id") or h.get("label"))
            n = node.setdefault(key, {"label": h.get("label") or key[1], "kind": h.get("kind", ""),
                                      "sev": "info", "paths": []})
            n["paths"].append(p["id"])
            if SEV.get(p["severity"], SEV["info"])[2] > SEV[n["sev"]][2]:
                n["sev"] = p["severity"]
            if key[1] not in cols[ci]:
                cols[ci].append(key[1])
    hidden = {}
    for ci in cols:
        if len(cols[ci]) > MAX_ROWS:
            hidden[ci] = len(cols[ci]) - (MAX_ROWS - 1)
            cols[ci] = cols[ci][: MAX_ROWS - 1]
    pos = {}
    for ci, ids in cols.items():
        for ri, nid in enumerate(ids):
            pos[(ci, nid)] = (20 + ci * COL_W, TOP + ri * ROW_H)
    rows = max(len(v) + (1 if c in hidden else 0) for c, v in cols.items())
    width, height = 20 + len(LAYERS) * COL_W, TOP + rows * ROW_H + 40

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" '
           f'role="img" aria-label="Attack path diagram" style="max-width:{width}px;font:12px sans-serif">']
    for ci, (_, title) in enumerate(LAYERS):
        x = 20 + ci * COL_W
        out.append(f'<rect x="{x - 8}" y="8" width="{BOX_W + 16}" height="{height - 16}" rx="8" fill="#f3f5f8"/>')
        out.append(f'<text x="{x + BOX_W / 2}" y="32" text-anchor="middle" font-weight="700" fill="#232f3e">{e(title)}</text>')

    # Lines first, low severity first, so the worst paths are drawn on top.
    for p in sorted(order, key=lambda p: SEV.get(p["severity"], SEV["info"])[2]):
        color, w, _ = SEV.get(p["severity"], SEV["info"])
        pts = [(layer_ix[h["layer"]], h.get("id") or h.get("label")) for h in p["hops"] if h.get("layer") in layer_ix]
        segs = []
        for a, b in zip(pts, pts[1:]):
            if a not in pos or b not in pos:
                continue
            (x1, y1), (x2, y2) = pos[a], pos[b]
            x1, y1, x2, y2 = x1 + BOX_W, y1 + BOX_H / 2, x2, y2 + BOX_H / 2
            mx = (x1 + x2) / 2
            segs.append(f"M{x1},{y1} C{mx},{y1} {mx},{y2} {x2},{y2}")
        if segs:
            tip = e(f"#{p['id']} [{p['severity']}] {p.get('title', '')}")
            out.append(f'<a href="#path-{e(str(p["id"]))}"><path d="{" ".join(segs)}" fill="none" stroke="{color}" '
                       f'stroke-width="{w}" stroke-opacity="0.85" stroke-linecap="round"><title>{tip}</title></path></a>')

    for (ci, nid), (x, y) in pos.items():
        n = node[(ci, nid)]
        color = SEV[n["sev"]][0]
        tip = e(f"{n['label']} {('(' + n['kind'] + ')') if n['kind'] else ''} - paths {', '.join('#' + str(i) for i in n['paths'])}")
        out.append(f'<g><title>{tip}</title><rect x="{x}" y="{y}" width="{BOX_W}" height="{BOX_H}" rx="6" '
                   f'fill="#fff" stroke="{color}" stroke-width="2"/>'
                   f'<rect x="{x}" y="{y}" width="6" height="{BOX_H}" rx="3" fill="{color}"/>'
                   f'<text x="{x + 12}" y="{y + 14}" fill="#1b1f24">{e(_short(n["label"]))}</text>'
                   f'<text x="{x + 12}" y="{y + 27}" fill="#5f6b7a" font-size="10">{e(_short(n["kind"], 26))}</text></g>')
    for ci, more in hidden.items():
        x, y = 20 + ci * COL_W, TOP + (MAX_ROWS - 1) * ROW_H
        out.append(f'<text x="{x + BOX_W / 2}" y="{y + 20}" text-anchor="middle" fill="#5f6b7a">+{more} more</text>')
    out.append("</svg>")

    legend = "".join(
        f'<span style="display:inline-flex;align-items:center;margin-right:14px">'
        f'<span style="display:inline-block;width:26px;height:{SEV[k][1]}px;background:{SEV[k][0]};margin-right:6px"></span>{k}</span>'
        for k in ("critical", "high", "medium", "low", "info"))
    counts = {k: sum(1 for p in paths if p["severity"] == k) for k in SEV}
    summary = ", ".join(f"{v} {k}" for k, v in counts.items() if v)
    table = "".join(
        f'<tr id="path-{e(str(p["id"]))}"><td>#{e(str(p["id"]))}</td><td><span class="sev {e(p["severity"])}">'
        f'{e(p["severity"])}</span></td><td>{e(p.get("title", ""))}</td><td>'
        + " → ".join(e(h.get("label", "")) for h in p["hops"]) + "</td></tr>"
        for p in sorted(paths, key=lambda p: -SEV.get(p["severity"], SEV["info"])[2]))
    # Choke points: nodes (not the internet) that carry the most critical and high paths.
    weight = {p["id"]: {"critical": 3, "high": 2}.get(p["severity"], 0) for p in paths}
    chokes = sorted(((sum(weight[i] for i in n["paths"]), len(n["paths"]), k, n) for k, n in node.items()
                     if k[0] > 0 and sum(weight[i] for i in n["paths"]) > 0 and len(n["paths"]) > 1),
                    key=lambda t: (-t[0], -t[1]))[:5]
    choke_html = ""
    if chokes:
        items = "".join(
            f"<li><b>{e(n['label'])}</b> ({e(LAYERS[k[0]][1].lower())}{', ' + e(n['kind']) if n['kind'] else ''}): "
            f"on {cnt} paths ({', '.join('#' + e(str(i)) for i in n['paths'])})</li>" for _, cnt, k, n in chokes)
        choke_html = f"<p><b>Choke points.</b> Fixing these cuts the most dangerous paths at once:</p><ul>{items}</ul>"
    return (f"<h3>Attack path map</h3><p>Every public way in that was found ({len(paths)} paths: {summary}). "
            "Each line is one path from the internet to what it can reach and how data could leave. "
            "Shared boxes are choke points: fixing one cuts every line through it. Hover for names; "
            "click a line to jump to its row.</p>"
            f"<p>{legend}</p><div style='overflow-x:auto'>{''.join(out)}</div>{choke_html}"
            f"<details><summary>Path list</summary><table><tr><th>#</th><th>Severity</th><th>Path</th>"
            f"<th>Hops</th></tr>{table}</table></details>")

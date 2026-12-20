"""Run statistics for the report: time per phase, Bedrock tokens, and approximate cost.

Prices are on-demand list prices in USD read from the AWS Price List API on 2026-12-20
(services AmazonBedrockFoundationModels and AmazonECS). They are estimates: discounts,
credits, Savings Plans and tax are not included. Override with INPUT_PRICE_PER_MTOK,
OUTPUT_PRICE_PER_MTOK, CACHE_READ_PRICE_PER_MTOK and CACHE_WRITE_PRICE_PER_MTOK.
"""
import html
import os

# model match -> (input, output, cache read, cache write) USD per 1M tokens, Global profiles.
# Regional (in-Region) profiles cost 10% more.
BEDROCK = [
    ("opus-5-5", (4.0, 20.0, 0.20, 5.0)),
    ("opus-5", (5.0, 25.0, 0.50, 6.25)),
    ("opus-4", (5.0, 25.0, 0.50, 6.25)),
    ("sonnet-5", (2.0, 10.0, 0.10, 2.5)),
    ("sonnet-4", (3.0, 15.0, 0.30, 3.75)),
    ("ergo-1", (1.0, 3.0, 0.03, 1.0)),  # cache write assumed at input price
]
PRICE_DATE = "2026-12-20"
# Fargate Linux x86, USD per vCPU-hour and per GB-hour.
FARGATE = {"ap-south-1": (0.04256, 0.004655), "us-east-1": (0.04048, 0.004445)}
FARGATE_DEFAULT = (0.04256, 0.004655)


def bedrock_prices(model_id: str) -> tuple[tuple[float, float, float, float], str]:
    env = [os.environ.get(k) for k in ("INPUT_PRICE_PER_MTOK", "OUTPUT_PRICE_PER_MTOK",
                                       "CACHE_READ_PRICE_PER_MTOK", "CACHE_WRITE_PRICE_PER_MTOK")]
    if env[0] and env[1]:
        return (float(env[0]), float(env[1]), float(env[2] or 0), float(env[3] or 0)), "set at deployment"
    m = (model_id or "").lower().replace(".", "-")
    for key, p in BEDROCK:
        if key in m:
            regional = not m.startswith("global-")
            if regional:
                p = tuple(round(x * 1.1, 4) for x in p)
            return p, f"list price {PRICE_DATE}, {'in-Region' if regional else 'Global'} inference"
    return (0.0, 0.0, 0.0, 0.0), "unknown model, cost not estimated"


def usage_of(agent) -> dict:
    """Token totals from a Strands agent; works after a failed run too."""
    try:
        u = dict(agent.event_loop_metrics.accumulated_usage)
    except Exception:  # noqa: BLE001
        u = {}
    try:
        cycles = agent.event_loop_metrics.cycle_count
        tools = {k: v.call_count for k, v in agent.event_loop_metrics.tool_metrics.items()}
    except Exception:  # noqa: BLE001
        cycles, tools = 0, {}
    return {"input": int(u.get("inputTokens") or 0), "output": int(u.get("outputTokens") or 0),
            "cache_read": int(u.get("cacheReadInputTokens") or 0),
            "cache_write": int(u.get("cacheWriteInputTokens") or 0),
            "model_calls": cycles, "tool_calls": tools}


def add(a: dict, b: dict) -> dict:
    out = dict(a or {})
    for k in ("input", "output", "cache_read", "cache_write", "model_calls"):
        out[k] = (out.get(k) or 0) + (b.get(k) or 0)
    return out


def estimate(model_id: str, usage: dict, region: str, seconds: float, cpu: float, mem_gb: float) -> dict:
    (pi, po, pr, pw), note = bedrock_prices(model_id)
    bedrock = (usage.get("input", 0) * pi + usage.get("output", 0) * po
               + usage.get("cache_read", 0) * pr + usage.get("cache_write", 0) * pw) / 1e6
    vcpu, gb = FARGATE.get(region, FARGATE_DEFAULT)
    hours = seconds / 3600
    fargate = hours * (cpu * vcpu + mem_gb * gb)
    return {"bedrock_usd": round(bedrock, 2), "fargate_usd": round(fargate, 3),
            "total_usd": round(bedrock + fargate, 2), "price_note": note,
            "prices": {"input": pi, "output": po, "cache_read": pr, "cache_write": pw,
                       "fargate_vcpu_hour": vcpu, "fargate_gb_hour": gb}}


def _dur(s: float) -> str:
    s = int(s or 0)
    return f"{s // 3600}h {s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m {s % 60:02d}s"


def render(stats: dict) -> str:
    if not stats:
        return "<p><i>No run statistics were recorded.</i></p>"
    e = html.escape
    u, c, ph = stats.get("usage", {}), stats.get("cost", {}), stats.get("phases", {})
    p = c.get("prices", {})
    phase_rows = "".join(f"<tr><td>{e(k)}</td><td>{_dur(v)}</td></tr>" for k, v in ph.items())
    tools = sorted((u.get("tool_calls") or {}).items(), key=lambda kv: -kv[1])
    tool_txt = ", ".join(f"{e(k)} {v}" for k, v in tools[:12]) or "–"
    return f"""
<p>Numbers for this run only. Costs are estimates from AWS on-demand list prices ({e(c.get('price_note', ''))});
they leave out discounts, credits, Savings Plans and tax. Your AWS bill is the true cost.</p>
<div class="cards">
<div class="card">Time taken<b>{_dur(stats.get('total_seconds'))}</b></div>
<div class="card">Input tokens<b>{u.get('input', 0):,}</b></div>
<div class="card">Output tokens<b>{u.get('output', 0):,}</b></div>
<div class="card">Approx. cost<b>${c.get('total_usd', 0):,.2f}</b></div>
</div>
<table style="width:auto">
<tr><th colspan="2">Time per step</th></tr>{phase_rows}
<tr><td><b>Total</b></td><td><b>{_dur(stats.get('total_seconds'))}</b></td></tr></table>
<table style="width:auto">
<tr><th>Item</th><th>Amount</th><th>Price</th><th>Cost (USD)</th></tr>
<tr><td>Bedrock input tokens</td><td>{u.get('input', 0):,}</td><td>${p.get('input', 0):g} per 1M</td><td rowspan="4">{c.get('bedrock_usd', 0):,.2f}</td></tr>
<tr><td>Bedrock output tokens (includes thinking)</td><td>{u.get('output', 0):,}</td><td>${p.get('output', 0):g} per 1M</td></tr>
<tr><td>Bedrock cache read tokens</td><td>{u.get('cache_read', 0):,}</td><td>${p.get('cache_read', 0):g} per 1M</td></tr>
<tr><td>Bedrock cache write tokens</td><td>{u.get('cache_write', 0):,}</td><td>${p.get('cache_write', 0):g} per 1M</td></tr>
<tr><td>Fargate task</td><td>{stats.get('cpu', 0):g} vCPU, {stats.get('mem_gb', 0):g} GB, {_dur(stats.get('total_seconds'))}</td>
<td>${p.get('fargate_vcpu_hour', 0):g}/vCPU-h, ${p.get('fargate_gb_hour', 0):g}/GB-h</td><td>{c.get('fargate_usd', 0):,.3f}</td></tr>
<tr><td colspan="3"><b>Total for this run</b></td><td><b>{c.get('total_usd', 0):,.2f}</b></td></tr>
</table>
<p>Model: <code>{e(stats.get('model', ''))}</code> · model calls: {u.get('model_calls', 0)} ·
tool calls: {sum(v for _, v in tools)} ({tool_txt}) · AWS API reads by the agent: {stats.get('api_reads', 0)}.
Small costs not counted: CodeBuild image build (only when the code changes), S3, SNS, CloudWatch Logs, AWS API calls.</p>"""

"""Run work items in parallel with a time limit per item, so one slow or unreachable
Region cannot hold up the scan. Late items are reported as timed out and left behind."""
import concurrent.futures as cf
import logging
import time

from botocore.config import Config

log = logging.getLogger("timebox")

# For quick probes: fail fast on a Region that does not answer.
FAST = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 2, "mode": "standard"})


def map_limited(fn, items, workers: int, limit_s: float, label: str = "item"):
    """Return [(item, result | None, error | None)] in input order."""
    items = list(items)
    pool = cf.ThreadPoolExecutor(max(1, workers))
    futs = {pool.submit(fn, it): i for i, it in enumerate(items)}
    out = [(it, None, "not started") for it in items]
    deadline = time.time() + limit_s * max(1, -(-len(items) // max(1, workers)))  # rounds of work
    started: dict = {}  # when each item was first seen running (queued time does not count)
    pending = set(futs)
    while pending:
        done, pending = cf.wait(pending, timeout=5, return_when=cf.FIRST_COMPLETED)
        for f in done:
            i = futs[f]
            try:
                out[i] = (items[i], f.result(), None)
            except Exception as e:  # noqa: BLE001
                out[i] = (items[i], None, f"{type(e).__name__}: {str(e)[:150]}")
        now = time.time()
        for f in list(pending):
            if f.running():
                started.setdefault(f, now)
            if (f in started and now - started[f] > limit_s) or now > deadline:
                i = futs[f]
                out[i] = (items[i], None, f"timed out after {int(limit_s)}s")
                log.warning("%s %s timed out after %ds; skipped", label, items[i], limit_s)
                pending.discard(f)
    pool.shutdown(wait=False, cancel_futures=True)
    return out

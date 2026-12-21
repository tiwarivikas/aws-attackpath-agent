"""Checkpoints in S3, so a failed or stopped scan resumes instead of starting over.

Layout, next to the run's report:
  reports/<account>/<run-id>/checkpoint/meta.json            attempts, phases done
  reports/<account>/<run-id>/checkpoint/data/<name>.json.gz  results of each finished step
  reports/<account>/<run-id>/checkpoint/prowler/<svc>/...    output of each finished Prowler service
  reports/<account>/<run-id>/checkpoint/agent/...            the AI conversation (Strands S3 session)
  reports/<account>/<run-id>/checkpoint/data/agent_state...  report sections, attack paths, summary

A new task resumes the newest run of the same account that has a checkpoint, did not
complete, is younger than RESUME_MAX_HOURS and has fewer than RESUME_MAX_ATTEMPTS
attempts. RESUME=off always starts a fresh scan.
"""
import datetime as dt
import gzip
import json
import logging
import threading
from pathlib import Path

from botocore.config import Config

log = logging.getLogger("checkpoint")
CFG = Config(retries={"max_attempts": 10, "mode": "adaptive"})


class Checkpoint:
    def __init__(self, s3, bucket: str, account: str, run_id: str):
        self.s3, self.bucket, self.account, self.run_id = s3, bucket, account, run_id
        self.base = f"reports/{account}/{run_id}/checkpoint/"
        self.meta = {"attempts": 0, "done": []}
        self._lock = threading.Lock()

    # ---------- helpers ----------
    def _put(self, key: str, body: bytes) -> None:
        self.s3.put_object(Bucket=self.bucket, Key=self.base + key, Body=body, ServerSideEncryption="aws:kms")

    def _get(self, key: str) -> bytes | None:
        try:
            return self.s3.get_object(Bucket=self.bucket, Key=self.base + key)["Body"].read()
        except Exception:  # noqa: BLE001
            return None

    # ---------- meta ----------
    def load_meta(self) -> dict:
        raw = self._get("meta.json")
        if raw:
            self.meta = json.loads(raw)
        return self.meta

    def save_meta(self) -> None:
        with self._lock:
            self._put("meta.json", json.dumps(self.meta, indent=1).encode())

    def start_attempt(self, image: str) -> int:
        self.meta["attempts"] = self.meta.get("attempts", 0) + 1
        self.meta.setdefault("history", []).append(
            {"attempt": self.meta["attempts"], "started": dt.datetime.now(dt.timezone.utc).isoformat(), "image": image})
        self.save_meta()
        return self.meta["attempts"]

    def mark(self, step: str) -> None:
        if step not in self.meta["done"]:
            self.meta["done"].append(step)
            self.save_meta()

    def has(self, step: str) -> bool:
        return step in self.meta.get("done", [])

    # ---------- data ----------
    def save(self, name: str, obj) -> None:
        self._put(f"data/{name}.json.gz", gzip.compress(json.dumps(obj, default=str).encode()))

    def load(self, name: str, default=None):
        raw = self._get(f"data/{name}.json.gz")
        return json.loads(gzip.decompress(raw)) if raw else default

    def save_step(self, step: str, obj) -> None:
        self.save(step, obj)
        self.mark(step)

    # ---------- Prowler outputs ----------
    def save_prowler_service(self, svc: str, out_dir: Path) -> None:
        for p in out_dir.rglob("*"):
            if p.is_file() and p.suffix in {".json", ".csv", ".log"}:
                self._put(f"prowler/{svc}/{p.relative_to(out_dir)}", p.read_bytes())
        with self._lock:
            done = self.meta.setdefault("prowler_done", [])
            if svc not in done:
                done.append(svc)
            self._put("meta.json", json.dumps(self.meta, indent=1).encode())

    def restore_prowler(self, out_root: Path) -> set[str]:
        done = set(self.meta.get("prowler_done", []))
        if not done:
            return done
        prefix = self.base + "prowler/"
        for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix):
            for o in page.get("Contents", []):
                dest = out_root / o["Key"][len(prefix):]
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(self.s3.get_object(Bucket=self.bucket, Key=o["Key"])["Body"].read())
        log.info("restored %d finished Prowler services", len(done))
        return done

    def agent_prefix(self) -> str:
        return self.base + "agent/"


def _age_hours(run_id: str) -> float:
    try:
        t = dt.datetime.strptime(run_id, "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 3600
    except ValueError:
        return 1e9


def find_resumable(s3, bucket: str, account: str, max_hours: float, max_attempts: int) -> tuple[str | None, str]:
    """Newest unfinished run with a checkpoint, or (None, reason)."""
    from agent.history import run_ids
    ids = run_ids(s3, bucket, account)
    for rid in reversed(ids):
        if _age_hours(rid) > max_hours:
            return None, f"newest unfinished run is older than {max_hours:g} h"
        cp = Checkpoint(s3, bucket, account, rid)
        if not cp._get("meta.json"):
            # A run without checkpoint is either complete or from an older version.
            summ = s3_json(s3, bucket, f"reports/{account}/{rid}/summary.json")
            if summ and summ.get("status") == "COMPLETED":
                return None, f"last run {rid} completed"
            continue
        meta = cp.load_meta()
        if meta.get("completed"):
            return None, f"last run {rid} completed"
        if meta.get("budget_reached"):
            return None, f"run {rid} stopped at its Bedrock budget"
        if meta.get("attempts", 0) >= max_attempts:
            return None, f"run {rid} already tried {meta['attempts']} times"
        return rid, f"resuming run {rid} (attempt {meta.get('attempts', 0) + 1} of {max_attempts})"
    return None, "no earlier run"


def s3_json(s3, bucket, key):
    try:
        return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    except Exception:  # noqa: BLE001
        return None

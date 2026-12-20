import datetime as dt
import io
import json

from agent import checkpoint, prowler_runner


class FakeS3:
    def __init__(self):
        self.o = {}

    def put_object(self, Bucket, Key, Body, **kw):
        self.o[Key] = Body if isinstance(Body, bytes) else Body.encode()

    def get_object(self, Bucket, Key):
        if Key not in self.o:
            raise KeyError(Key)
        return {"Body": io.BytesIO(self.o[Key])}

    def get_paginator(self, name):
        s3 = self

        class P:
            def paginate(self, Bucket, Prefix, Delimiter=None):
                keys = sorted(k for k in s3.o if k.startswith(Prefix))
                if Delimiter:
                    pre = sorted({Prefix + k[len(Prefix):].split(Delimiter)[0] + Delimiter
                                  for k in keys if Delimiter in k[len(Prefix):]})
                    yield {"CommonPrefixes": [{"Prefix": p} for p in pre]}
                else:
                    yield {"Contents": [{"Key": k} for k in keys]}
        return P()


def rid(hours_ago):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)).strftime("%Y%m%dT%H%M%SZ")


def test_save_load_and_steps():
    s3 = FakeS3()
    cp = checkpoint.Checkpoint(s3, "b", "111", "r1")
    cp.start_attempt("img")
    cp.save_step("iam_simulation", [{"arn": "x"}])
    again = checkpoint.Checkpoint(s3, "b", "111", "r1")
    again.load_meta()
    assert again.has("iam_simulation") and again.load("iam_simulation") == [{"arn": "x"}]
    assert again.start_attempt("img") == 2


def test_find_resumable_rules():
    s3 = FakeS3()
    assert checkpoint.find_resumable(s3, "b", "111", 24, 3)[0] is None
    r = rid(2)
    cp = checkpoint.Checkpoint(s3, "b", "111", r)
    cp.start_attempt("img")
    assert checkpoint.find_resumable(s3, "b", "111", 24, 3)[0] == r
    cp.start_attempt("img"); cp.start_attempt("img")          # 3 attempts used
    got, why = checkpoint.find_resumable(s3, "b", "111", 24, 3)
    assert got is None and "3 times" in why
    cp.meta["attempts"] = 1; cp.meta["completed"] = True; cp.save_meta()
    assert checkpoint.find_resumable(s3, "b", "111", 24, 3)[0] is None
    old = rid(30)
    checkpoint.Checkpoint(s3, "b", "222", old).start_attempt("img")
    assert checkpoint.find_resumable(s3, "b", "222", 24, 3)[0] is None


def test_completed_run_without_checkpoint_blocks_resume_of_older():
    s3 = FakeS3()
    older, newer = rid(5), rid(1)
    checkpoint.Checkpoint(s3, "b", "111", older).start_attempt("img")
    s3.put_object("b", f"reports/111/{newer}/summary.json", json.dumps({"status": "COMPLETED"}))
    assert checkpoint.find_resumable(s3, "b", "111", 24, 3)[0] is None


def test_prowler_outputs_restore(tmp_path):
    s3 = FakeS3()
    cp = checkpoint.Checkpoint(s3, "b", "111", "r1")
    out = tmp_path / "a" / "iam"
    out.mkdir(parents=True)
    (out / "iam.ocsf.json").write_text("[]")
    cp.save_prowler_service("iam", out)
    cp2 = checkpoint.Checkpoint(s3, "b", "111", "r1")
    cp2.load_meta()
    done = cp2.restore_prowler(tmp_path / "b")
    assert done == {"iam"} and (tmp_path / "b" / "iam" / "iam.ocsf.json").read_text() == "[]"


def test_prowler_skips_done_services(monkeypatch, tmp_path):
    ran, saved = [], []
    monkeypatch.setattr(prowler_runner, "list_services", lambda: ["iam", "s3", "ec2"])
    monkeypatch.setattr(prowler_runner, "_run_one_inner",
                        lambda svc, *a: ran.append(svc) or {"service": svc, "status": "ok"})
    res = prowler_runner.run_all([], tmp_path, skip={"iam"}, on_done=lambda s, p: saved.append(s))
    assert sorted(ran) == ["ec2", "s3"] and sorted(saved) == ["ec2", "s3"]
    assert {r["service"] for r in res} == {"iam", "s3", "ec2"}

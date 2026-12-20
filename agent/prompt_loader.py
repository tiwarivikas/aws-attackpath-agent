"""Load the assessment prompts: the copy baked into the image, or the latest from GitHub.

With PROMPT_SOURCE=github the agent reads prompts/*.md from the branch the
customer chose at setup, pinned to the commit SHA it resolves at start. The SHA
and link go into the report so every run shows exactly which prompt it used.
A prompt cannot widen what the agent can do: tools and the IAM role are fixed
in the image and the stack.
"""
import json
import logging
import urllib.request
from pathlib import Path

log = logging.getLogger("prompt")
FILES = ["assessment.md", "runtime.md"]
BUNDLED = Path(__file__).resolve().parent.parent / "prompts"
MAX_BYTES = 200_000


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "aws-attackpath-agent"})
    with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310 (fixed https host)
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{url} is larger than {MAX_BYTES} bytes")
    return data


def _bundled(reason: str = "", files: list[str] | None = None) -> tuple[str, dict]:
    text = "\n\n".join((BUNDLED / f).read_text() for f in files or FILES)
    sha = (BUNDLED.parent / "SOURCE_SHA").read_text().strip() if (BUNDLED.parent / "SOURCE_SHA").exists() else "unknown"
    return text, {"source": "bundled", "sha": sha, "note": reason}


def load(source: str, repo: str, ref: str, files: list[str] | None = None) -> tuple[str, dict]:
    files = files or FILES
    if source != "github" or not repo or repo == "none":
        return _bundled(files=files)
    try:
        commit = json.loads(_get(f"https://api.github.com/repos/{repo}/commits/{ref}"))
        sha = commit["sha"]
        parts = [_get(f"https://raw.githubusercontent.com/{repo}/{sha}/prompts/{f}").decode() for f in files]
        meta = {"source": "github", "repo": repo, "ref": ref, "sha": sha,
                "url": f"https://github.com/{repo}/tree/{sha}/prompts",
                "changes": f"https://github.com/{repo}/commits/{ref}/prompts"}
        log.info("prompt from github %s@%s", repo, sha[:12])
        return "\n\n".join(parts), meta
    except Exception as e:  # noqa: BLE001
        log.warning("github prompt fetch failed, using bundled copy: %s", e)
        return _bundled(f"github fetch failed: {e}", files)

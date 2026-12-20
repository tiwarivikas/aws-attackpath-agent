from agent import prompt_loader


def test_bundled_has_both_files():
    text, meta = prompt_loader.load("bundled", "", "main")
    assert meta["source"] == "bundled"
    assert "senior AWS security engineer" in text and "Runtime rules" in text


def test_github_falls_back(monkeypatch):
    def boom(url):
        raise OSError("offline")
    monkeypatch.setattr(prompt_loader, "_get", boom)
    text, meta = prompt_loader.load("github", "owner/repo", "main")
    assert meta["source"] == "bundled" and "offline" in meta["note"]

"""Coverage evidence: everything that could hide a finding must change it."""
import subprocess

import scan_coverage


def _git(path, *args):
    subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


def test_revisions_list_head_and_ancestors(tmp_path):
    _git(tmp_path, "init", "-q")
    for name in ("a", "b"):
        (tmp_path / name).write_text(name)
        _git(tmp_path, "add", ".")
        _git(tmp_path, "commit", "-qm", name)

    head, ancestors = scan_coverage.revisions(str(tmp_path))

    assert head == ancestors[0]
    assert len(ancestors) == 2


def test_no_repository_means_no_revision(tmp_path):
    assert scan_coverage.revisions(str(tmp_path)) == (None, [])


def test_only_a_branch_ref_matches_a_branch_name(monkeypatch):
    monkeypatch.delenv("BUILD_SOURCEBRANCH", raising=False)
    monkeypatch.setenv("GITHUB_REF", "refs/pull/7/merge")
    assert scan_coverage.branch_name(None) == "refs/pull/7/merge"
    assert scan_coverage.branch_name("refs/heads/main") == "main"


def test_ignore_files_and_inline_suppressions_change_the_fingerprint(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("run(x)\n")
    base = scan_coverage.suppression_fingerprint(str(tmp_path))

    source.write_text("run(y)\n")
    assert scan_coverage.suppression_fingerprint(str(tmp_path)) == base

    source.write_text("run(y)  # nosec\n")
    marked = scan_coverage.suppression_fingerprint(str(tmp_path))
    assert marked != base

    (tmp_path / ".semgrepignore").write_text("app.py\n")
    assert scan_coverage.suppression_fingerprint(str(tmp_path)) != marked


def test_config_hash_depends_on_rules_and_version():
    first = scan_coverage.config_hash("1.0.0", "semgrep", {"severity": "high"}, "s")
    assert first != scan_coverage.config_hash("1.0.1", "semgrep", {"severity": "high"}, "s")
    assert first != scan_coverage.config_hash("1.0.0", "semgrep", None, "s")

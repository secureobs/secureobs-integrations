"""Evidence that lets the server close findings a scan no longer reports.

The server only resolves a finding when it knows which branch and commit were scanned, that the
commit descends from the one where the finding was last seen, that nothing was skipped and that
nothing changed what the scanner looks at. Anything this module cannot establish is omitted,
and omitted evidence never closes anything.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess

log = logging.getLogger(__name__)

MAX_ANCESTORS = 2_000
_MAX_FILE_BYTES = 2 * 1024 * 1024
_SKIP_DIRS = {".git", "node_modules"}
# Files that exclude paths or rules from a scan.
_CONFIG_FILES = re.compile(
    r"^(\.semgrepignore|\.trivyignore(\.ya?ml)?|trivy\.ya?ml|osv-scanner\.toml|\.bandit|"
    r"\.checkov\.ya?ml|\.eslintignore|\.eslintrc(\..*)?|eslint\.config\..*)$")
# Inline suppressions make a finding disappear without fixing it.
_MARKERS = re.compile(r"nosemgrep|#\s*nosec|checkov:skip|trivy:ignore|eslint-disable")


def _git(workspace: str, *args: str) -> str | None:
    try:
        # The workspace is untrusted: no hooks or filesystem monitor may run.
        proc = subprocess.run(
            ["git", "-c", f"safe.directory={workspace}", "-c", "core.fsmonitor=false",
             "-c", "core.hooksPath=/dev/null", "-C", workspace, *args],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


def branch_name(explicit: str | None) -> str | None:
    ref = explicit or os.environ.get("GITHUB_REF") or os.environ.get("BUILD_SOURCEBRANCH")
    if not ref:
        return None
    # A pull-request or tag ref keeps its prefix and so never matches a branch name.
    return ref.removeprefix("refs/heads/")[:256]


def revisions(workspace: str) -> tuple[str | None, list[str]]:
    """HEAD and its ancestors, newest first. A shallow clone yields only what it has."""
    out = _git(workspace, "rev-list", f"--max-count={MAX_ANCESTORS}", "HEAD")
    hashes = out.split() if out else []
    if not hashes:
        return None, []
    return hashes[0], hashes


def suppression_fingerprint(workspace: str) -> str:
    """Digest of every ignore file and inline suppression in the workspace."""
    digest = hashlib.sha256()
    for root, dirs, files in os.walk(workspace):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(root, name)
            try:
                if os.path.islink(path) or os.path.getsize(path) > _MAX_FILE_BYTES:
                    continue
                with open(path, "rb") as handle:
                    content = handle.read()
            except OSError:
                digest.update(f"unreadable:{path}".encode("utf-8", "surrogateescape"))
                continue
            if b"\0" in content[:4096]:
                continue
            relative = os.path.relpath(path, workspace).encode("utf-8", "surrogateescape")
            if _CONFIG_FILES.match(name):
                digest.update(relative + b"\0" + hashlib.sha256(content).digest())
                continue
            for line in content.decode("utf-8", "replace").splitlines():
                if _MARKERS.search(line):
                    digest.update(relative + b"\0" + line.strip().encode() + b"\n")
    return digest.hexdigest()


def config_hash(image_version: str, scanner: str, config: object, suppressions: str) -> str:
    material = json.dumps([image_version, scanner, config, suppressions], sort_keys=True, default=str)
    return hashlib.sha256(material.encode()).hexdigest()

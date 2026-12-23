#!/usr/bin/env python3
"""Cheap script-level check: does this GitHub repo have an official vulnerability-reporting
channel (GHSA private reporting enabled, a SECURITY.md, or a security-contact section in
CONTRIBUTING.md)?

Exists so Phase 2 can drop a candidate before spending any LLM/agent token on it, instead of
discovering "no channel at all" only at Phase 5 after a full deep-dive -- this happened once
(FusionPBX, 2026-12-17): SECURITY.md 404, GHSA private reporting disabled, only lead a
copyright-header email, and the gap wasn't caught until the report was already drafted.

has_official_channel() returns True/False/None -- None means "couldn't determine" (API
error, rate limit, network timeout, or the package string isn't a GitHub org/repo at all).
Callers must treat None as "don't drop it," not as False -- a transient failure must never
silently discard a real candidate.

CONTRIBUTING.md fallback added 2026-12-21: freeipa/freeipa has no SECURITY.md and private
vuln reporting disabled (both 404/false -- a clean NO_CHANNEL per the checks below), but its
CONTRIBUTING.md has a "Security Vulnerabilities" section pointing to the Red Hat Product
Security Team -- a real channel the original checks couldn't see. Unlike SECURITY.md (whose
mere existence is itself the signal), CONTRIBUTING.md exists in nearly every repo regardless
of security content, so its *existence* can't be the test -- the content near the word
"security" has to actually look like a contact (an email or a URL).
"""
import base64
import json
import re
import subprocess
import sys


def _gh_api(path: str) -> tuple[int, str]:
    try:
        out = subprocess.run(
            ["gh", "api", path], capture_output=True, text=True, timeout=30
        )
        return out.returncode, out.stdout + out.stderr
    except (subprocess.TimeoutExpired, OSError):
        return -1, ""


def parse_package(package: str):
    """'org/repo' or 'GENERIC:org/repo' -> (org, repo); anything else -> None."""
    if not package:
        return None
    pkg = package.split(":", 1)[-1] if ":" in package else package
    if pkg.count("/") != 1:
        return None
    owner, repo = pkg.split("/", 1)
    return owner, repo


def has_official_channel(owner: str, repo: str) -> bool | None:
    code, text = _gh_api(f"repos/{owner}/{repo}/private-vulnerability-reporting")
    if code == 0:
        try:
            if json.loads(text).get("enabled"):
                return True
        except json.JSONDecodeError:
            return None
    elif '"status":"404"' not in text:
        return None  # rate limit / network / repo-not-found -- not a verdict

    for path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        code, text = _gh_api(f"repos/{owner}/{repo}/contents/{path}")
        if code == 0:
            return True
        if '"status":"404"' not in text:
            return None

    for path in ("CONTRIBUTING.md", ".github/CONTRIBUTING.md", "CONTRIBUTING.rst"):
        code, text = _gh_api(f"repos/{owner}/{repo}/contents/{path}")
        if code != 0:
            if '"status":"404"' not in text:
                return None
            continue
        try:
            content = base64.b64decode(json.loads(text).get("content", "")).decode(
                "utf-8", errors="replace"
            )
        except (json.JSONDecodeError, ValueError):
            return None
        for m in re.finditer(r"security", content, re.IGNORECASE):
            window = content[m.start() : m.start() + 400]
            if re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", window) or re.search(
                r"https?://\S+", window
            ):
                return True

    return False


if __name__ == "__main__":
    parsed = parse_package(sys.argv[1])
    if not parsed:
        print("UNKNOWN (not a github org/repo package string)")
        sys.exit(2)
    result = has_official_channel(*parsed)
    print({True: "HAS_CHANNEL", False: "NO_CHANNEL", None: "UNKNOWN (check manually, do not drop)"}[result])
    sys.exit({True: 0, False: 1, None: 2}[result])

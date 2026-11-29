#!/usr/bin/env python3
"""Type/shape linter for data/analysis.private.json.

This exists because of a real incident (2026-11-22 through 2026-11-29): two
entries had `bypass_note` written as a one-element list instead of a plain
string (CVE-2026-114516, CVE-2026-24118), both from otherwise-correct Phase 2
triage batches by different subagent sessions on different days. Nothing in
the write path (git-safety protocol only checks "is this valid JSON") or the
read path (render.py assumed every text field is always a str) caught it, so
every daily collect.py run crashed in render_analysis_index() at the very last
step - after that day's real work (new candidates, promotions, GHSA ingestion)
but *before* the "commit and push" step - discarding it. This repeated
silently for 8 consecutive days because a separate, unrelated --verify
--purge-bad step kept committing daily, which made the git log look healthy.

This script is the write-time half of the fix (the read-time half is the
defensive type-coercion added to render.py). Run it right after json.dump()
and before `git add` in every Phase 2/3/4 subagent's git-safety sequence - see
CLAUDE.md's analysis.private.json schema section, which now mandates this. It
is intentionally cheap (no network, no git) so there's no excuse to skip it.

Two tiers, matching scripts/lint_report.py's convention:
  FAIL - a Python type that would actually crash string concatenation/joins
         downstream (a list/dict/int/bool where a str-or-None field is read).
         This is the exact bug class the incident above was. Blocks (exit 1).
  WARN - a value outside the documented enum (BYPASS_STATES/REPORT_STATES/
         MECHANISM_CLASSES) or an odd-looking key. These don't crash anything
         today and there's substantial pre-existing drift in the real data
         (mechanism_class in particular is mostly free text in practice, not
         the controlled vocabulary analysis.py documents), so they're
         informational only and never block a commit.

Usage:
    python3 scripts/lint_analysis.py                       # lints data/analysis.private.json
    python3 scripts/lint_analysis.py path/to/other.json     # lints an explicit path

Exit code 0 unless at least one FAIL. WARN never affects the exit code.
"""
from __future__ import annotations

import json
import os
import re
import sys

_SCRIPT_DIR = os.path.dirname(__file__)
sys.path.insert(0, _SCRIPT_DIR)
import analysis as analysis_store  # noqa: E402  (needs sys.path tweak above)

DEFAULT_PATH = os.path.join(_SCRIPT_DIR, "..", "data", "analysis.private.json")

# Fields that must be a plain string or None - the exact class of bug this
# script exists to catch (a list, dict, int, or bool sneaking in instead).
_STRING_OR_NONE_FIELDS = (
    "reviewed_date", "patch_commit", "bypass_note", "report_channel",
    "report_id", "report_date", "report_severity", "title", "package",
    "mechanism",
)
# related_cve is the one field that's legitimately allowed to be a list of
# strings (a self-found bypass can relate to more than one upstream CVE/GHSA -
# see STRANDS-AGENTS-SESSION-STORAGE-PERMS-TOCTOU, ZEPHYR-ADC-SEQ-VALIDATE-
# SIBLING-GAP for real examples) - str, list[str], or None are all fine.
_STRING_OR_LIST_OR_NONE_FIELDS = ("related_cve",)
_BOOL_OR_NONE_FIELDS = ("patch_complete",)
# already_known has real-world drift (a few entries hold explanatory text
# instead of true/false) that isn't the crash-causing bug this script guards
# against, so it's enum/type-checked at WARN tier, not FAIL - see below.

_ENUM_WARN_FIELDS = {
    "bypass": set(analysis_store.BYPASS_STATES),
    "report_status": set(analysis_store.REPORT_STATES),
}
# mechanism_class is documented as a closed vocabulary in analysis.py but in
# practice most entries hold a free-text description instead (verified: ~800
# of ~2000 entries deviate) - enforcing it would make this lint useless as a
# pre-commit gate, so None/empty is the only thing checked, everything else
# is accepted silently.

_GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$")
_DISCOVERY_KEY_RE = re.compile(r"^[A-Z][A-Z0-9-]*$")  # SCREAMING-KEBAB self-found keys


def lint(path: str) -> tuple[list[str], list[str]]:
    """Returns (fail_messages, warn_messages)."""
    fails: list[str] = []
    warns: list[str] = []

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        fails.append(f"file not found: {path}")
        return fails, warns
    except json.JSONDecodeError as e:
        fails.append(f"invalid JSON: {e}")
        return fails, warns

    if not isinstance(data, dict):
        fails.append(f"top level must be an object, got {type(data).__name__}")
        return fails, warns

    for key, entry in data.items():
        if not isinstance(entry, dict):
            fails.append(f"{key}: entry must be an object, got {type(entry).__name__}")
            continue
        if not (_CVE_RE.match(key) or _GHSA_RE.match(key) or _DISCOVERY_KEY_RE.match(key)):
            warns.append(f"{key}: key doesn't look like CVE-YYYY-N, GHSA-xxxx-xxxx-xxxx, or a "
                        f"SCREAMING-KEBAB discovery key - double check it's not a typo")

        for field in _STRING_OR_NONE_FIELDS:
            if field in entry and entry[field] is not None and not isinstance(entry[field], str):
                fails.append(f"{key}.{field}: expected str or null, got "
                             f"{type(entry[field]).__name__} ({entry[field]!r})")

        for field in _STRING_OR_LIST_OR_NONE_FIELDS:
            val = entry.get(field)
            if val is None or isinstance(val, str):
                continue
            if isinstance(val, list) and all(isinstance(x, str) for x in val):
                continue
            fails.append(f"{key}.{field}: expected str, list[str], or null, got "
                         f"{type(val).__name__} ({val!r})")

        for field in _BOOL_OR_NONE_FIELDS:
            if field in entry and entry[field] is not None and not isinstance(entry[field], bool):
                fails.append(f"{key}.{field}: expected bool or null, got "
                             f"{type(entry[field]).__name__} ({entry[field]!r})")

        if "reviewed" in entry and not isinstance(entry["reviewed"], bool):
            fails.append(f"{key}.reviewed: expected bool, got "
                         f"{type(entry['reviewed']).__name__} ({entry['reviewed']!r})")

        if "already_known" in entry and entry["already_known"] is not None \
                and not isinstance(entry["already_known"], bool):
            warns.append(f"{key}.already_known: expected bool or null, got "
                         f"{type(entry['already_known']).__name__} ({entry['already_known']!r}) - "
                         f"holds explanatory text instead, consider moving that into bypass_note")

        for field, allowed in _ENUM_WARN_FIELDS.items():
            val = entry.get(field)
            if val is not None and val not in allowed:
                warns.append(f"{key}.{field}: {val!r} is not one of {sorted(allowed)}")

    return fails, warns


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PATH
    path = os.path.normpath(path)
    fails, warns = lint(path)
    print(f"=== {path} ===")
    for msg in warns:
        print(f"  WARN {msg}")
    for msg in fails:
        print(f"  FAIL {msg}")
    if not fails:
        print(f"ALL PASS{f' ({len(warns)} warning(s))' if warns else ''}")
        return 0
    print(f"--> {len(fails)} failure(s), {len(warns)} warning(s)")
    return 1


if __name__ == "__main__":
    sys.exit(main())

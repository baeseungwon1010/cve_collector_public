#!/usr/bin/env python3
"""Backlog/completion gate for /explore-new.

Problem this closes (2026-12-05): Phase 1's "new candidate" detection used only
`reviewed: false`. Once Phase 2 classifies something as WORTH-DEEP-DIVE
(bypass="suspected"), `reviewed` flips to True -- so if a run ends before that
candidate reaches a terminal report_status (Phase 5 drafted, or resolved back
down to none/unreachable/undeterminable), it silently disappears from every
future run's view. Over several months this left a 20-item backlog that no
session ever picked back up.

This script lists every candidate that has "passed" (bypass is "suspected" or
"confirmed") but hasn't reached a terminal report_status yet. It is meant to be
run twice per /explore-new invocation:

  1. At the START of Phase 1 -- merge its output into this run's working queue
     alongside newly-discovered candidates, so stalled work from any previous
     session always gets picked back up, not just new CVEs.
  2. At the END, as a mandatory completion gate -- the run is not considered
     finished while this exits 1, UNLESS every remaining item's bypass_note
     already records one of the three documented stop reasons (30+ minutes
     blocked on a proof setup, a genuinely ambiguous call referred to the
     user, or (2026-12-13) a "HOLD-FOR-CHAIN" marker for a confirmed finding
     that misses the CVSS>=7.5-and-real-impact submission bar on its own --
     see PLAYBOOK.md Sec.6). A pending item with no such note is an
     incomplete run, not a legitimate stop. Unlike the other two, a
     HOLD-FOR-CHAIN item is a deliberate every-run revisit, not a one-time
     stop -- re-scan it for a chaining opportunity each time this gate
     fires, since the pool of confirmed findings it could chain with keeps
     growing.

Exit code 0 = nothing pending. Exit code 1 = pending items exist (see stdout).
"""
import json
import sys

TERMINAL_REPORT_STATUS = {
    "drafted", "submitted", "triaged", "fixed", "rejected", "informational", "n/a",
}
PASSED_BYPASS = {"suspected", "confirmed"}


def main() -> int:
    with open("data/analysis.private.json", encoding="utf-8") as f:
        analysis = json.load(f)

    pending = []
    for key, entry in analysis.items():
        if entry.get("bypass") in PASSED_BYPASS and entry.get("report_status") not in TERMINAL_REPORT_STATUS:
            pending.append((key, entry.get("bypass"), entry.get("report_status"), entry.get("title")))

    if not pending:
        print("PENDING: 0 - every WORTH/confirmed candidate has reached a terminal report_status.")
        return 0

    pending.sort(key=lambda row: row[0])
    print(f"PENDING: {len(pending)} candidate(s) have not reached Phase 5 (or a documented stop reason):")
    for key, bypass, report_status, title in pending:
        print(f"  {key} | bypass={bypass} report_status={report_status} | {title}")
    print()
    print("Each of these MUST be continued (Phase 3/4/4b/5 as appropriate for its current bypass")
    print("state) in this run, unless its bypass_note already records one of the two allowed stop")
    print("reasons (30+ min blocked on a proof setup, or a genuinely ambiguous call referred to the")
    print("user). A pending item with no such note recorded is an incomplete run, not a valid stop.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

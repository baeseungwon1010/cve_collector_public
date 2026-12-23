#!/usr/bin/env python3
"""Phase 0: re-check WATCH-flagged (unpatched-at-review-time) CVEs for a new patch.

Filters analysis.private.json for bypass=="undeterminable" entries whose
bypass_note contains an explicit "WATCH" marker, then queries GitHub's public
Advisory API (GET /advisories?cve_id=...) for a patched_versions/
first_patched_version signal. Zero-write: just reports which keys flipped to
patched so a human/agent can decide whether to reopen for incomplete-fix
analysis. Does not touch analysis.private.json itself.
"""
import json
import subprocess
import sys

def gh_api(path):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None

def main():
    with open("data/analysis.private.json") as f:
        a = json.load(f)

    cands = [
        (k, v) for k, v in a.items()
        if v.get("bypass") == "undeterminable" and "WATCH" in (v.get("bypass_note") or "")
    ]
    print(f"WATCH candidates: {len(cands)}")

    newly_patched = []
    still_unpatched = []
    no_signal = []

    for k, v in cands:
        advisories = gh_api(f"/advisories?cve_id={k}")
        if not advisories:
            no_signal.append(k)
            continue
        patched_any = False
        detail = None
        for adv in advisories:
            for vuln in adv.get("vulnerabilities", []) or []:
                pv = vuln.get("patched_versions")
                if pv:
                    patched_any = True
                    detail = (adv.get("ghsa_id"), vuln.get("package", {}).get("name"), pv)
                    break
            if patched_any:
                break
        if patched_any:
            newly_patched.append((k, detail))
        else:
            still_unpatched.append(k)

    print(f"\nPATCHED (re-review candidates, {len(newly_patched)}):")
    for k, detail in newly_patched:
        print(f"  {k}  ->  {detail}")

    print(f"\nstill unpatched: {len(still_unpatched)}")
    print(f"no GHSA signal (closed-source/no advisory): {len(no_signal)}")

    sys.exit(1 if newly_patched else 0)

if __name__ == "__main__":
    main()

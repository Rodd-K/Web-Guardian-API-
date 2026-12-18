"""Module 5/6: turning stored rows into answers. Pure functions: no database, no web.

Because these only take dictionaries and return dictionaries, they are easy to
unit-test with a few made-up numbers.
"""

# Higher number = more serious. "pass" is the best state.
SEVERITY_RANK = {"pass": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
GRADES = ["A", "B", "C", "D", "F", "N/A"]


def _ran(meta: dict, findings: dict, fid: str) -> bool:
    """Did the scan run the module that owns this check, and did it finish?"""
    module = fid.split(".")[0]
    check = "cookies" if module == "disclosure" else module      # disclosure belongs to the cookies check
    return check in meta.get("checks", ["tls", "headers", "cookies"]) and f"{module}.error" not in findings


def compare_scans(a: dict, b: dict, a_findings: dict, b_findings: dict) -> dict:
    """What changed between an OLDER scan (a) and a NEWER scan (b) of the same site?

    a_findings / b_findings look like {"tls.expired": {"severity": "critical", "title": "..."}, ...}
    Each change is called:
        fixed          it was a problem and is now gone, or now passes
        better         same check, less serious (but still a problem)
        worse          same check, more serious
        new            a problem that was not there before
        newly_checked  a problem in a module the older scan did not run
        not_checked    it was a problem, but the newer scan did not run (or finish) that module
    Checks whose state did not change are only counted.

    A fixed problem often just DISAPPEARS (an expired certificate is replaced by a
    "valid" check with a different name), which is why we ask whether the module ran.
    """
    def brief(s):
        return {"id": s["id"], "host": s["host"], "scanned_at": s["scanned_at"], "score": s["overall_score"], "grade": s["overall_grade"]}

    changes, same = [], 0
    for fid in sorted(set(a_findings) | set(b_findings)):
        if fid.endswith(".error"):
            continue                                     # internal markers, not real checks
        before, after = a_findings.get(fid), b_findings.get(fid)
        mild = ("pass", "info")
        kind = None
        if before is None:
            if after["severity"] not in mild:
                kind = "new" if _ran(a, a_findings, fid) else "newly_checked"
        elif after is None:
            if before["severity"] not in mild:
                kind = "fixed" if _ran(b, b_findings, fid) else "not_checked"
        elif SEVERITY_RANK[after["severity"]] > SEVERITY_RANK[before["severity"]]:
            kind = "worse"
        elif SEVERITY_RANK[after["severity"]] < SEVERITY_RANK[before["severity"]]:
            kind = "fixed" if after["severity"] == "pass" else "better"

        if kind is None:
            same += 1
        else:
            # A fixed problem is named after the PROBLEM ("Cookies readable by JavaScript"),
            # not after the passing check that replaced it ("Every cookie has HttpOnly").
            named = before if kind in ("fixed", "not_checked") else (after or before)
            changes.append({"id": fid, "title": named["title"], "before": before["severity"] if before else None,
                            "after": after["severity"] if after else None, "change": kind})

    order = {"worse": 0, "new": 1, "newly_checked": 2, "better": 3, "fixed": 4, "not_checked": 5}
    changes.sort(key=lambda c: (order[c["change"]], c["id"]))
    delta = None if a["overall_score"] is None or b["overall_score"] is None else b["overall_score"] - a["overall_score"]
    return {"a": brief(a), "b": brief(b), "score_change": delta, "changes": changes, "unchanged": same}


def build_dashboard(raw: dict) -> dict:
    """Totals, grade counts, one row per website, and the most common problems."""
    scans = raw["scans"]                        # oldest first
    scored = [s["overall_score"] for s in scans if s["overall_score"] is not None]
    grades = {g: 0 for g in GRADES}
    for s in scans:
        grades[s["overall_grade"] if s["overall_grade"] in grades else "N/A"] += 1

    by_host: dict[str, list[dict]] = {}
    for s in scans:
        by_host.setdefault(s["host"], []).append(s)

    hosts = []
    for host, items in by_host.items():
        latest = items[-1]
        previous = next((s for s in reversed(items[:-1]) if s["overall_score"] is not None), None)
        change = None
        if previous is not None and latest["overall_score"] is not None:
            change = latest["overall_score"] - previous["overall_score"]
        hosts.append({"host": host, "scans": len(items), "latest_id": latest["id"], "latest_grade": latest["overall_grade"],
                      "latest_score": latest["overall_score"], "last_scanned": latest["scanned_at"], "change": change})
    hosts.sort(key=lambda h: h["latest_id"], reverse=True)

    return {
        "total_scans": len(scans),
        "total_hosts": len(by_host),
        "average_score": round(sum(scored) / len(scored)) if scored else None,
        "grades": grades,
        "hosts": hosts,
        "top_findings": raw["top_findings"],
        "recent": list(reversed(scans[-10:])),
    }

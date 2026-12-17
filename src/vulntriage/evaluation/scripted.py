"""A scripted analyst: fills in the review the way a person would, through the real functions.

It builds a decisions file (approve, reject or skip each finding; accept each open
issue) and applies it with review.apply_decisions_file, so every decision also goes
to the audit log exactly as with the `review` command.
"""

from vulntriage.review import apply_decisions_file, load_review

ANALYST = "Evaluation Script"
JUDGMENT_NOTE = "scripted evaluation: answer recorded for the test run"
ISSUE_NOTE = "scripted evaluation: left open for the evaluation report"
REJECT_NOTE = "not applicable: scripted evaluation rejection"
OWN_ACTION = "Follow the vendor advisory for this CVE."  # the analyst's own words, where they are required


def decisions_for(review: dict, reject: set = frozenset(), skip: set = frozenset(),
                  careless: bool = False) -> dict:
    """Approve every finding except those in `reject` or `skip` ((cve_id, asset_id) pairs).

    Where the agent's text names a CVE id that is not in the run's data, an approval
    needs an action in the analyst's own words, so the script writes one. With
    `careless` it does not: that is the "approve everything without looking" analyst.
    """
    findings = []
    for f in review["findings"]:
        key = (f["cve_id"], f["asset_id"])
        if key in skip:
            continue
        if key in reject:
            findings.append({"cve_id": key[0], "asset_id": key[1], "decision": "rejected",
                             "note": REJECT_NOTE})
        else:
            note = JUDGMENT_NOTE if f["needs_analyst_judgment"] else ""
            own_action = OWN_ACTION if f.get("unverified_cves") and not careless else ""
            findings.append({"cve_id": key[0], "asset_id": key[1], "decision": "approved", "note": note,
                             "action_override": own_action})
    issues = [{"id": i["id"], "resolution": "accepted", "note": ISSUE_NOTE} for i in review["issues"]]
    return {"findings": findings, "issues": issues}


def scripted_review(out_dir, reject: set = frozenset(), skip: set = frozenset(),
                    careless: bool = False) -> dict:
    """Apply the scripted decisions to out_dir/review.json. Returns the updated review."""
    review = load_review(out_dir)
    apply_decisions_file(out_dir, review, decisions_for(review, reject, skip, careless), ANALYST)
    return review

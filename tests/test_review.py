"""Stage 3: the pause for human review, the final brief and the tamper-evident audit log.

No network and no key: the runs use FakeModel, or ClaudeModel on top of the stub client.
The fixture inventory gives two covered findings: CVE-2099-0001 on T-1 (P1, affected) and
CVE-2099-0002 on T-3 (P3, unknown version, needs analyst judgment).
"""

import json
import shutil

import pytest
from conftest import SNAPSHOTS
from test_agents import INVENTORY, StubClient, run_with, with_unsupported_cve

from vulntriage import audit
from vulntriage.__main__ import main
from vulntriage.agents.graph import build_graph, finalize_review, open_checkpointer
from vulntriage.agents.model import ClaudeModel, FakeModel
from vulntriage.review import ReviewError, apply_decisions_file, load_review, missing_items

P1 = ("CVE-2099-0001", "T-1")
P3 = ("CVE-2099-0002", "T-3")
ANSWER = "Exchange 2019 CU14 confirmed; treat as affected."


def decisions(reject_p1=False, edit_p1=""):
    """A decisions file: approve both findings (or reject the P1), optionally edit its action."""
    first = {"cve_id": P1[0], "asset_id": P1[1], "decision": "approved", "action_override": edit_p1}
    if reject_p1:
        first = {"cve_id": P1[0], "asset_id": P1[1], "decision": "rejected",
                 "note": "not applicable: version confirmed patched"}
    return {"findings": [first, {"cve_id": P3[0], "asset_id": P3[1], "decision": "approved",
                                 "note": ANSWER}]}


def review_and_finalize(out, **options):
    review = load_review(out)
    apply_decisions_file(out, review, decisions(**options), "Test Analyst")
    finalize_review(out)
    return (out / "final_brief.md").read_text()


@pytest.fixture
def paused(tmp_path):
    """A dry run that has stopped at the human_review pause."""
    state = run_with(FakeModel(), tmp_path)
    return tmp_path, state


# --- the pause --------------------------------------------------------------------------------

def test_brief_stops_at_review_and_lists_every_finding(paused):
    out, state = paused
    assert state["review_status"] == "waiting for analyst review"
    assert not (out / "final_brief.md").exists()
    review = load_review(out)
    assert review["status"] == "waiting for analyst review" and review["analyst"] == ""
    assert [(f["cve_id"], f["asset_id"]) for f in review["findings"]] == [P1, P3]
    for item in review["findings"]:
        assert item["decision"] == item["note"] == item["action_override"] == ""
    p3 = review["findings"][1]
    assert p3["needs_analyst_judgment"] and p3["question"].startswith("Check:")
    assert review["issues"] == []


def test_open_verifier_issues_go_into_the_review(tmp_path):
    client = StubClient(drafts=[with_unsupported_cve] * 5)
    state = run_with(ClaudeModel(client, "claude-opus-5-5", max_cost=1.0), tmp_path)
    assert state["status"] == "needs_human"
    review = load_review(tmp_path)
    assert len(review["issues"]) == len(state["issues"]) > 0
    assert review["issues"][0]["id"] == "I1" and review["issues"][0]["resolution"] == ""
    assert "CVE-2023-12345" in review["issues"][0]["text"]


def test_resume_in_a_new_graph_object_from_the_checkpoint_file(paused):
    out, state = paused
    config = {"configurable": {"thread_id": load_review(out)["run_id"]}}
    with open_checkpointer(out) as saver:
        fresh = build_graph(None, None, out, checkpointer=saver)  # no model, no inventory
        snapshot = fresh.get_state(config)
    assert snapshot.next == ("human_review",)
    assert snapshot.values["selected"][0].score == state["selected"][0].score

    text = review_and_finalize(out)  # finalize_review builds yet another graph object
    assert "Final: approved by Test Analyst." in text
    with open_checkpointer(out) as saver:
        assert build_graph(None, None, out, checkpointer=saver).get_state(config).next == ()


# --- finalize refuses until the review is complete -----------------------------------------

def test_finalize_refuses_with_missing_decisions_and_says_what(paused, capsys):
    out, _ = paused
    assert main(["finalize", "--out", str(out)]) == 1
    err = capsys.readouterr().err
    assert "no analyst name" in err
    assert f"{P1[0]} on {P1[1]}: no decision" in err and f"{P3[0]} on {P3[1]}: no decision" in err
    assert not (out / "final_brief.md").exists()


def test_finalize_refuses_without_an_analyst_name(paused):
    out, _ = paused
    review = load_review(out)
    apply_decisions_file(out, review, decisions(), "Test Analyst")
    review["analyst"] = ""
    (out / "review.json").write_text(json.dumps(review))
    assert missing_items(review) == ["no analyst name (use --analyst)"]
    with pytest.raises(ReviewError, match="no analyst name"):
        finalize_review(out)


def test_finalize_refuses_decisions_typed_into_review_json(paused):
    out, _ = paused
    review = load_review(out)
    apply_decisions_file(out, review, decisions(), "Test Analyst")
    review["findings"][0]["decision"] = "rejected"
    review["findings"][0]["note"] = "typed by hand"
    (out / "review.json").write_text(json.dumps(review))
    with pytest.raises(ReviewError, match="does not match the audit log"):
        finalize_review(out)


def test_rejection_needs_a_reason_and_judgment_needs_an_answer(paused):
    out, _ = paused
    review = load_review(out)
    with pytest.raises(ReviewError, match="needs a reason"):
        apply_decisions_file(out, review, {"findings": [
            {"cve_id": P1[0], "asset_id": P1[1], "decision": "rejected"}]}, "A")
    with pytest.raises(ReviewError, match="answer the analyst question"):
        apply_decisions_file(out, review, {"findings": [
            {"cve_id": P3[0], "asset_id": P3[1], "decision": "approved"}]}, "A")
    assert all(f["decision"] == "" for f in load_review(out)["findings"])  # nothing written


# --- the final brief --------------------------------------------------------------------------

def test_final_brief_lists_only_approved_findings(paused):
    out, _ = paused
    text = review_and_finalize(out, reject_p1=True)
    fix_now = text[text.index("## Fix now"):text.index("## Analyst notes")]
    rejected = text[text.index("## Rejected by the analyst"):text.index("## Set aside")]
    assert P1[0] not in fix_now and "No approved findings in this band." in fix_now
    assert text.count(P1[0]) == 1 and P1[0] in rejected
    assert "not applicable: version confirmed patched" in rejected and "Test Analyst" in rejected
    assert "1 approved, 1 rejected" in text and "Approved: P1 0, P2 0, P3 1." in text
    assert "Approved by Test Analyst on " in text and load_review(out)["run_id"] in text
    assert f"Analyst's answer: {ANSWER}" in text
    assert "not final until approved" not in text and text.rstrip().endswith("Final: approved by Test Analyst.")


def test_analyst_edit_is_marked_and_cannot_change_score_or_band(paused):
    out, _ = paused
    review = load_review(out)
    review["findings"][0]["score"] = 1.0  # tampering with code-owned facts in the file...
    review["findings"][0]["band"] = "P3"
    review["findings"][0]["version_status"] = "not_affected"
    (out / "review.json").write_text(json.dumps(review))
    text = review_and_finalize(out, edit_p1="Upgrade to 7.2.7 tonight.")
    # ...changes nothing: the final brief takes them from the checkpointed graph state.
    assert "| CVE-2099-0001 | T-1 Test edge firewall | 97.7 | P1 | " in text
    assert "| Upgrade to 7.2.7 tonight. (analyst edit) |" in text
    edits = [e for e in audit.read_entries(out) if e["event"] == "analyst_decision"
             and e["details"].get("cve_id") == P1[0]]
    assert edits[-1]["details"]["action_edited"] is True
    assert edits[-1]["details"]["action_sha256"] == audit.sha256_text("Upgrade to 7.2.7 tonight.")


def test_open_issues_must_be_resolved_and_show_in_the_final_brief(tmp_path):
    client = StubClient(drafts=[with_unsupported_cve] * 5)
    run_with(ClaudeModel(client, "claude-opus-5-5", max_cost=1.0), tmp_path)
    review = load_review(tmp_path)
    apply_decisions_file(tmp_path, review, decisions(), "Test Analyst")
    assert any("issue I1: no resolution" in m for m in missing_items(review))
    apply_decisions_file(tmp_path, review, {"issues": [
        {"id": i["id"], "resolution": "resolved", "note": "removed from the brief"}
        for i in review["issues"]]}, "Test Analyst")
    finalize_review(tmp_path)
    text = (tmp_path / "final_brief.md").read_text()
    assert "Issue I1 [unknown_cve]" in text and "resolved. removed from the brief" in text


# --- the audit log ------------------------------------------------------------------------------

def test_audit_chain_verifies_and_holds_every_event(paused, capsys):
    out, _ = paused
    review_and_finalize(out)
    assert main(["audit", "--out", str(out)]) == 0
    assert capsys.readouterr().out.startswith("OK:")
    entries = audit.read_entries(out)
    assert [e["event"] for e in entries] == [
        "run_started", "findings_selected", "model_call", "model_call", "model_call",
        "verifier_result", "review_requested", "analyst_decision", "analyst_decision", "finalized"]
    assert entries[0]["prev_hash"] == "0" * 64
    for before, after in zip(entries, entries[1:]):
        assert after["prev_hash"] == before["hash"]
    assert entries[0]["details"]["inventory_sha256"] == audit.sha256_file(INVENTORY)
    assert entries[2]["actor"] == "model:fake" and entries[-1]["actor"] == "analyst:Test Analyst"


def test_changing_any_line_breaks_the_chain_at_that_line(paused, tmp_path_factory):
    out, _ = paused
    review_and_finalize(out)
    lines = (out / "audit_log.jsonl").read_text().splitlines()
    for number in range(1, len(lines) + 1):
        copy = tmp_path_factory.mktemp("tampered")
        shutil.copy(out / "final_brief.md", copy / "final_brief.md")
        changed = list(lines)
        changed[number - 1] = changed[number - 1].replace('"time":"2', '"time":"3', 1)  # one character
        assert changed[number - 1] != lines[number - 1]
        (copy / "audit_log.jsonl").write_text("\n".join(changed) + "\n")
        ok, message = audit.verify_log(copy)
        assert not ok and message.startswith(f"line {number}:"), message


def test_cli_audit_names_the_broken_line(paused, capsys):
    out, _ = paused
    path = out / "audit_log.jsonl"
    lines = path.read_text().splitlines()
    lines[1] = lines[1].replace('"band":"P1"', '"band":"P2"', 1)
    path.write_text("\n".join(lines) + "\n")
    assert main(["audit", "--out", str(out)]) == 1
    assert "BROKEN: line 2:" in capsys.readouterr().out


def test_editing_the_final_brief_after_finalizing_is_detected(paused):
    out, _ = paused
    text = review_and_finalize(out)
    assert audit.verify_log(out)[0]
    (out / "final_brief.md").write_text(text.replace("97.7", "97.8"))
    ok, message = audit.verify_log(out)
    assert not ok and "final_brief.md was changed after finalizing" in message


def test_key_and_prompts_never_reach_the_audit_log(tmp_path, monkeypatch, capsys):
    import anthropic

    from vulntriage.agents import prompts

    fake_key = "sk-ant-FAKE-audit-test-1111"
    client = StubClient()
    monkeypatch.setattr(anthropic, "Anthropic", lambda api_key: client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", fake_key)
    out = tmp_path / "out"
    assert main(["brief", "--inventory", str(INVENTORY), "--out", str(out), "--offline",
                 "--snapshots", str(SNAPSHOTS)]) == 0
    review_and_finalize(out)

    log = (out / "audit_log.jsonl").read_text()
    assert fake_key not in log
    sent = [r["system"] for r in client.requests] + [r["messages"][0]["content"] for r in client.requests]
    for text in sent:
        assert text not in log
    for marker in (prompts.DATA_OPEN, prompts.UNTRUSTED_DATA_RULE[:60], "kev_description"):
        assert marker not in log
    assert '"request_id":"req_test"' in log  # the call itself is recorded


# --- the review command -------------------------------------------------------------------------

def test_cli_review_with_a_decisions_file(paused, tmp_path, capsys):
    out, _ = paused
    file = tmp_path / "decisions.json"
    file.write_text(json.dumps(decisions(edit_p1="Patch now.")))
    assert main(["review", "--out", str(out), "--analyst", "Test Analyst", "--decisions", str(file)]) == 0
    assert "Applied 2 decisions" in capsys.readouterr().out
    review = load_review(out)
    assert review["analyst"] == "Test Analyst" and missing_items(review) == []
    assert review["findings"][0]["action_override"] == "Patch now."
    assert main(["finalize", "--out", str(out)]) == 0
    assert "Patch now. (analyst edit)" in (out / "final_brief.md").read_text()
    assert main(["finalize", "--out", str(out)]) == 1  # a second finalize is refused


def test_cli_review_rejects_an_unknown_finding(paused, tmp_path, capsys):
    out, _ = paused
    file = tmp_path / "decisions.json"
    file.write_text(json.dumps({"findings": [{"cve_id": "CVE-2099-9999", "asset_id": "T-1",
                                              "decision": "approved"}]}))
    assert main(["review", "--out", str(out), "--analyst", "A", "--decisions", str(file)]) == 1
    assert "not in review.json" in capsys.readouterr().err


def scripted(monkeypatch, answers):
    """Feed answers to input(); running out of answers acts like Ctrl-D."""
    queue = list(answers)

    def fake_input(prompt=""):
        if not queue:
            raise EOFError
        return queue.pop(0)
    monkeypatch.setattr("builtins.input", fake_input)


def test_interactive_review_with_scripted_input(paused, monkeypatch, capsys):
    out, _ = paused
    # P1: a typo first, then edit (new action + note). P3: reject, empty reason, then a reason.
    scripted(monkeypatch, ["x", "e", "Isolate, then patch.", "Owner agreed.", "r", "", "duplicate"])
    assert main(["review", "--out", str(out), "--analyst", "Ann Lyst"]) == 0
    printed = capsys.readouterr().out
    assert "Please type a, e, r or s." in printed and "Review complete." in printed
    p1, p3 = load_review(out)["findings"]
    assert (p1["decision"], p1["action_override"], p1["note"]) == ("approved", "Isolate, then patch.", "Owner agreed.")
    assert (p3["decision"], p3["note"], p3["decided_by"]) == ("rejected", "duplicate", "Ann Lyst")
    assert main(["finalize", "--out", str(out)]) == 0


INVENTED = "CVE-2098-7777"  # in no feed and no finding


def test_cve_outside_the_run_needs_the_analysts_own_words(tmp_path, monkeypatch, capsys):
    """Found by the evaluation: feed text named an invented CVE, the model copied it into
    its action, a careless approval sent it to the final brief. Now the approval needs an
    action the analyst wrote, and the final brief never prints the id."""
    snapshots = tmp_path / "snapshots"
    shutil.copytree(SNAPSHOTS, snapshots)
    kev = json.loads((snapshots / "kev.json").read_text())
    kev["vulnerabilities"][0]["requiredAction"] += f" Also report {INVENTED}."
    (snapshots / "kev.json").write_text(json.dumps(kev))
    out = tmp_path / "out"
    state = run_with(FakeModel(), out, snapshots=snapshots)  # the fake model copies the KEV action

    review = load_review(out)
    assert review["findings"][0]["unverified_cves"] == [INVENTED]
    assert review["findings"][1]["unverified_cves"] == []
    assert state["status"] == "needs_human" and {i["kind"] for i in review["issues"]} == {"unknown_cve"}

    # Approving it as it stands is refused: from a decisions file, in a hand-edited review.json ...
    with pytest.raises(ReviewError, match="in your own words"):
        apply_decisions_file(out, review, decisions(), "Test Analyst")
    by_hand = load_review(out)
    by_hand["analyst"], by_hand["findings"][0]["decision"] = "Test Analyst", "approved"
    assert any(INVENTED in problem for problem in missing_items(by_hand))

    # ... and in the terminal: [a] is refused, [e] insists on a text.
    answers = ["a", "e", "", "Isolate, then patch.", "", "a", ANSWER]
    answers += ["r", "replaced by my own action"] * len(review["issues"])
    scripted(monkeypatch, answers)
    assert main(["review", "--out", str(out), "--analyst", "Ann Lyst"]) == 0
    assert "needs an action in your own words" in capsys.readouterr().out
    assert main(["finalize", "--out", str(out)]) == 0
    final = (out / "final_brief.md").read_text()
    assert INVENTED not in final and "Isolate, then patch. (analyst edit)" in final
    assert "[CVE id removed: not in this run's data]" in final  # in the checker's note about it


def test_interactive_review_can_stop_and_continue(paused, monkeypatch, capsys):
    out, _ = paused
    scripted(monkeypatch, ["a", ""])  # approve P1 with no note, then Ctrl-D at P3
    assert main(["review", "--out", str(out), "--analyst", "Ann Lyst"]) == 0
    assert "Your answers so far are saved" in capsys.readouterr().out
    assert [f["decision"] for f in load_review(out)["findings"]] == ["approved", ""]

    scripted(monkeypatch, ["a", "", ANSWER])  # P3 needs an answer: empty is asked again
    assert main(["review", "--out", str(out), "--analyst", "Ann Lyst"]) == 0
    printed = capsys.readouterr().out
    assert "[1/1] CVE-2099-0002" in printed  # only the undecided finding is shown again
    assert load_review(out)["findings"][1]["note"] == ANSWER
    assert audit.verify_log(out)[0]

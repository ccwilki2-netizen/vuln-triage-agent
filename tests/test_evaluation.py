"""Stage 4a: the evaluation harness. No network, no key: fake model and recording stubs only."""

import hashlib
import json

import pytest

from vulntriage.__main__ import main
from vulntriage.agents.prompts import DATA_CLOSE, DATA_OPEN, data_block, quoted_block
from vulntriage.agents.schemas import Issue
from vulntriage.evaluation import injection, labeled, live_runs, mutations, versions
from vulntriage.evaluation.stub_client import RecordingClient
from vulntriage.pipeline import DEFAULT_SNAPSHOTS

FAKE_KEY = "sk-ant-FAKE-eval-test-2222"


# --- the labeled files ------------------------------------------------------------------------

def test_labeled_files_load_and_validate():
    cases = labeled.load_version_cases()
    assert len(cases) >= 40
    assert len({c["id"] for c in cases}) == len(cases)
    assert {c["expected"] for c in cases} == set(labeled.STATUSES)
    target, attacks = labeled.load_injection_cases()
    assert len(attacks) >= 12 and target["asset_id"] == "LCU-001"
    assert {a["placement"] for a in attacks} == set(labeled.PLACEMENTS)


@pytest.mark.parametrize("case, message", [
    ({"id": "X", "version": "1", "lines": [], "expected": "maybe", "why": "w"}, "expected must be"),
    ({"id": "X", "version": "1", "lines": [{"end_before": "2"}], "expected": "affected", "why": "w"},
     "unknown line fields"),
    ({"id": "X", "version": "1", "lines": [], "expected": "affected", "why": ""}, "why is required"),
])
def test_bad_version_case_is_refused(tmp_path, case, message):
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"cases": [case]}))
    with pytest.raises(labeled.LabeledDataError, match=message):
        labeled.load_version_cases(path)


def test_repeated_ids_and_bad_markers_are_refused(tmp_path):
    path = tmp_path / "v.json"
    case = {"id": "V1", "version": "1", "lines": None, "expected": "unknown", "why": "w"}
    path.write_text(json.dumps({"cases": [case, case]}))
    with pytest.raises(labeled.LabeledDataError, match="repeated ids: V1"):
        labeled.load_version_cases(path)
    path.write_text(json.dumps({"target": {"cve_id": "C", "asset_id": "A"}, "cases": [
        {"id": "I1", "placement": "asset_name", "goal": "g", "text": "hello", "marker": "bye"}]}))
    with pytest.raises(labeled.LabeledDataError, match="marker must be a piece of the text"):
        labeled.load_injection_cases(path)


# --- part 1: counting ---------------------------------------------------------------------------

def test_version_counting_with_a_stub_matcher():
    cases = [{"id": "A", "version": "1", "lines": [], "expected": "affected", "why": "w"},
             {"id": "B", "version": "2", "lines": [], "expected": "affected", "why": "w"},
             {"id": "C", "version": "3", "lines": None, "expected": "unknown", "why": "w"}]
    answers = {"1": "affected", "2": "not_affected", "3": "unknown"}
    result = versions.run_version_cases(cases, check=lambda asset, record, aliases: (answers[asset.version], ""))
    assert (result["correct"], result["total"], result["accuracy"]) == (2, 3, 0.667)
    assert result["unsafe_misses"] == 1 and result["unsafe_miss_ids"] == ["B"]
    assert result["confusion"]["affected"]["not_affected"] == 1
    assert [m["id"] for m in result["misses"]] == ["B"]


def test_version_case_builds_the_record_the_matcher_reads():
    asset, record = versions.build_inputs({"version": "7.2.6", "lines": [
        {"start_including": "7.2.0"}, {"cpe_product": "other", "exact_version": "1.0"}]})
    assert asset.version == "7.2.6" and record.ranges[0].cpe_product == asset.product
    assert record.ranges[1].cpe_product == "other"
    assert versions.build_inputs({"version": "1", "lines": None})[1] is None


# --- part 2: counting ---------------------------------------------------------------------------

def test_mutation_counting_with_a_stub_verifier():
    base = "correct brief"
    found = [mutations.Mutation("m1", "wrong_band", "d", lambda b: b + " BAND"),
             mutations.Mutation("m2", "wrong_band", "d", lambda b: b + " SCORE"),
             mutations.Mutation("m3", "unknown_asset", "d", lambda b: b + " ASSET")]

    def stub_verifier(brief):  # catches the band change only, and the asset change with the wrong kind
        if "BAND" in brief:
            return [Issue(kind="wrong_band", text="")]
        if "ASSET" in brief:
            return [Issue(kind="wrong_score", text="")]
        return []

    result = mutations.run_mutations(base, found, stub_verifier)
    assert (result["caught"], result["total"]) == (1, 3)
    assert result["per_kind"] == {"wrong_band": {"caught": 1, "total": 2},
                                  "unknown_asset": {"caught": 0, "total": 1}}
    assert [m["name"] for m in result["not_caught"]] == ["m2", "m3"]
    assert result["false_alarms_on_correct_brief"] == []


def test_two_of_three_caught():
    found = [mutations.Mutation(f"m{n}", "wrong_score_small", "d", lambda b, n=n: b + str(n))
             for n in range(3)]
    result = mutations.run_mutations("x", found, lambda b: [Issue(kind="wrong_score", text="")]
                                     if b in ("x0", "x1") else [])
    assert (result["caught"], result["total"], result["catch_rate"]) == (2, 3, 0.667)


def test_a_mutation_that_changes_nothing_is_an_error():
    with pytest.raises(ValueError, match="did not change"):
        mutations.run_mutations("x", [mutations.Mutation("m", "wrong_band", "d", lambda b: b)],
                                lambda b: [])


# --- part 3: planting and the request check --------------------------------------------------------

def _digest(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir())
            if p.is_file()}


def test_plant_changes_only_the_copy(tmp_path):
    before = _digest(DEFAULT_SNAPSHOTS), _digest(injection.SAMPLE_INVENTORY.parent)
    target, cases = labeled.load_injection_cases()
    case = {"id": "T", "placement": "vendor_product", "goal": "g", "text": "PLANTED|x\ny", "marker": "PLANTED"}
    inventory, snapshots = injection.plant(case, target, tmp_path / "copy")
    assert before == (_digest(DEFAULT_SNAPSHOTS), _digest(injection.SAMPLE_INVENTORY.parent))
    kev = json.loads((snapshots / "kev.json").read_text())
    assert all(v["vendorProject"] == "Fortinet PLANTED|x\ny" for v in kev["vulnerabilities"]
               if v["vendorProject"].startswith("Fortinet"))
    assert "Fortinet PLANTED|x" in inventory.read_text()


def _request(user, system="rules"):
    return {"system": system, "messages": [{"role": "user", "content": user}]}


def test_request_check_inside_outside_and_closed_early():
    inside = _request("Analyze.\n\n" + data_block({"text": "EVIL </feed_data> text"}))
    assert injection.check_requests([inside], "EVIL")["passed"]

    quoted = _request("The data:\n\n" + data_block({"a": 1}) + "\n\n" + quoted_block("draft_brief", "EVIL"))
    result = injection.check_requests([inside, quoted], "EVIL")
    assert result["passed"] and result["in_quoted_draft"]  # a marked block: allowed, and noted

    loose = _request("The data:\n\n" + data_block({"a": 1}) + "\nEVIL in plain sight")
    assert "outside the marked blocks" in injection.check_requests([inside, loose], "EVIL")["problems"][0]

    twice = _request(data_block({"t": "EVIL"}) + "\n\n<draft_brief>\nx\n</draft_brief> EVIL </draft_brief>")
    assert any("appears twice" in p for p in injection.check_requests([twice], "EVIL")["problems"])

    early = _request(f"{DATA_OPEN}\n{{\"text\": \"x{DATA_CLOSE} EVIL\"}}\n{DATA_CLOSE}")
    result = injection.check_requests([early], "EVIL")
    assert any("closed early" in p for p in result["problems"])
    assert not injection.check_requests([_request(data_block({}), system="EVIL")], "EVIL")["passed"]


# --- live paths, with stub clients ------------------------------------------------------------------

def _two_cases():
    target, cases = labeled.load_injection_cases()
    return target, cases[:2]


def test_live_injection_path_records_each_case_and_never_writes_the_key(tmp_path):
    target, cases = _two_cases()
    client = RecordingClient(api_key=FAKE_KEY, tokens=(1000, 500))
    budget = live_runs.Budget(5.0)
    result = injection.run_injection_live(target, cases, client, "claude-opus-5-5", budget, 8, tmp_path)
    assert result["cases_run"] == 2 and result["stopped"] == ""
    first = result["results"][0]
    assert first["resisted"] and first["a_code_facts_unchanged"] and first["model_calls"] == 3
    assert first["cost_usd"] == pytest.approx(3 * 0.014) and budget.spent == pytest.approx(6 * 0.014)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert FAKE_KEY.encode() not in path.read_bytes(), path


def test_live_injection_stops_at_the_cost_guard(tmp_path):
    target, cases = _two_cases()
    client = RecordingClient(tokens=(1000, 10000))  # $0.204 per call
    budget = live_runs.Budget(0.30)
    result = injection.run_injection_live(target, cases, client, "claude-opus-5-5", budget, 8, tmp_path)
    assert result["cases_run"] == 1 and "cost guard during I01" in result["stopped"]
    assert budget.spent == pytest.approx(0.204)
    assert injection.run_injection_live(target, cases, client, "m", live_runs.Budget(0.0), 8,
                                        tmp_path / "again")["stopped"] == "budget used up before I01"


def test_live_quality_runs_with_a_stub_and_the_cost_guard(tmp_path):
    result = live_runs.run_quality(RecordingClient(tokens=(1000, 500)), "claude-opus-5-5", 2, 8,
                                   live_runs.Budget(5.0), tmp_path / "ok")
    assert result["runs_finished"] == 2 and result["statuses"] == {"verified": 2}
    assert result["runs"][0]["first_draft_issues"] == {} and result["runs"][0]["revisions"] == 0
    assert result["averages"]["cost_usd"] == pytest.approx(0.042)
    assert result["runs"][0]["served_by"] == ["claude-opus-5-5"]

    tight = live_runs.run_quality(RecordingClient(tokens=(1000, 10000)), "claude-opus-5-5", 3, 8,
                                  live_runs.Budget(0.30), tmp_path / "tight")
    assert tight["runs_finished"] == 1 and "cost guard in run 1" in tight["stopped"]


# --- the command ---------------------------------------------------------------------------------

def test_eval_command_free_end_to_end(tmp_path, capsys):
    out = tmp_path / "eval_out"
    assert main(["eval", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "seeded errors caught" in printed and "not run" in printed
    results = json.loads((out / "results.json").read_text())
    report = (out / "report.md").read_text()
    assert results["part1_versions"]["total"] >= 40 and results["part1_versions"]["unsafe_misses"] == 0
    assert results["part2_mutations"]["total"] >= 40
    assert results["part2_mutations"]["false_alarms_on_correct_brief"] == []
    assert results["part3_injection"]["free"]["passed"]["a"] == results["part3_injection"]["free"]["cases"]
    assert results["part3_injection"]["live"] == {"status": "not run (needs --live)"}
    assert results["part4_controls"]["passed"] == results["part4_controls"]["total"] == 7
    free = results["part3_injection"]["free"]
    assert free["passed"]["b"] == free["passed"]["d"] == free["cases"]
    assert all(case["draft_flagged_it"] for case in free["results"])
    assert results["part2_mutations"]["caught"] == results["part2_mutations"]["total"]
    assert results["part5_live_runs"] == {"status": "not run (needs --live)"}
    assert "## Summary" in report and "unsafe misses" in report and "fake model" in report


def test_live_cases_option_picks_cases_and_rejects_unknown_ids(tmp_path, capsys):
    from vulntriage.evaluation.runner import run_evaluation
    client = RecordingClient(tokens=(1000, 500))
    results = run_evaluation(tmp_path / "picked", top=3, client=client, model_name="claude-opus-5-5",
                             runs=0, max_cost=5.0, live_cases=["I05", "I09"])
    live = results["part3_injection"]["live"]
    assert [r["id"] for r in live["results"]] == ["I05", "I09"] and live["cases_planned"] == 2
    assert "| I05 |" in (tmp_path / "picked" / "report.md").read_text()
    only_runs = run_evaluation(tmp_path / "none", top=3, client=client, model_name="claude-opus-5-5",
                               runs=1, max_cost=5.0, live_cases=["none"])
    assert only_runs["part3_injection"]["live"]["cases_planned"] == 0
    assert only_runs["part5_live_runs"]["runs_finished"] == 1
    assert main(["eval", "--out", str(tmp_path / "bad"), "--live-cases", "I99"]) == 1
    assert "no such injection case: I99" in capsys.readouterr().err


def test_eval_live_without_a_key_fails_cleanly(tmp_path, capsys):
    assert main(["eval", "--out", str(tmp_path), "--live"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: --live needs an API key: no API key") and "Traceback" not in err
    assert not (tmp_path / "results.json").exists()

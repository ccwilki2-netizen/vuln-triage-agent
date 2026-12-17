"""The API key loader, and proof that the key never reaches the logs or the terminal."""

import json

import pytest
from conftest import FIXTURES, SNAPSHOTS
from test_agents import StubClient

from vulntriage.agents.credentials import CredentialsError, load_api_key

FAKE = "sk-ant-FAKE-test-value-0000"


def test_env_var_wins_over_file(tmp_path, monkeypatch):
    path = tmp_path / "file"
    path.write_text("from-the-file\n")
    monkeypatch.setenv("VULNTRIAGE_KEY_FILE", str(path))
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE)
    assert load_api_key() == FAKE


def test_file_is_the_fallback(tmp_path, monkeypatch):
    path = tmp_path / "file"
    path.write_text(f"  {FAKE}\n")
    monkeypatch.setenv("VULNTRIAGE_KEY_FILE", str(path))
    assert load_api_key() == FAKE


def test_missing_key_error_does_not_guess(tmp_path):
    with pytest.raises(CredentialsError, match="no API key"):
        load_api_key()


def test_key_never_appears_in_outputs(tmp_path, monkeypatch, capsys):
    import anthropic

    from vulntriage.__main__ import main

    received = {}

    def fake_client(api_key):
        received["api_key"] = api_key
        return StubClient()

    monkeypatch.setattr(anthropic, "Anthropic", fake_client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE)
    out = tmp_path / "out"
    code = main(["brief", "--inventory", str(FIXTURES / "inventory.csv"), "--out", str(out),
                 "--offline", "--snapshots", str(SNAPSHOTS)])
    printed = capsys.readouterr()

    assert code == 0 and received["api_key"] == FAKE  # the SDK client got it...
    assert FAKE not in printed.out and FAKE not in printed.err  # ...and nothing else did
    for path in out.iterdir():  # bytes: also covers the binary checkpoint.sqlite
        assert FAKE.encode() not in path.read_bytes(), path.name
    log = [json.loads(line) for line in (out / "run_log.jsonl").read_text().splitlines()]
    assert sum(line["event"] == "model_call" for line in log) == 3


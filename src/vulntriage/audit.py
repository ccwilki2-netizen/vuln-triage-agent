"""The tamper-evident audit log: out/audit_log.jsonl.

One JSON object per line, only ever appended to:

    {"actor": ..., "details": {...}, "event": ..., "hash": ..., "prev_hash": ..., "seq": 1, "time": ...}

- `hash` is the SHA-256 of the entry's canonical JSON without the `hash` field
  (sorted keys, no spaces).
- `prev_hash` is the previous entry's hash; the first entry uses 64 zeros.

So every line depends on every line before it: change one character anywhere and
that line's hash no longer matches, or the next line's prev_hash no longer does.
`verify_log` finds the first line where that happens. It also checks that
final_brief.md still has the SHA-256 recorded in the last `finalized` event.

This is tamper-EVIDENT, not tamper-proof: someone who can write the file can
rebuild the whole chain. Keep a copy of the last hash somewhere else (a ticket,
an email) to close that gap.

Never put a prompt or an API key in `details`.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

LOG_NAME = "audit_log.jsonl"
FINAL_BRIEF_NAME = "final_brief.md"
GENESIS_HASH = "0" * 64


def canonical(data: dict) -> str:
    """The one exact text form we hash and write: sorted keys, no spaces."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(entry: dict) -> str:
    """SHA-256 of the entry without its own `hash` field."""
    body = {key: value for key, value in entry.items() if key != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_entries(out_dir: str | Path) -> list[dict]:
    """All entries as dicts (assumes the file is valid JSON lines; use verify_log to check)."""
    path = Path(out_dir) / LOG_NAME
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def append_event(out_dir: str | Path, event: str, actor: str, details: dict) -> dict:
    """Add one entry at the end of the log, chained to the last one. Returns the entry."""
    path = Path(out_dir) / LOG_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    last = json.loads(lines[-1]) if lines else None
    entry = {
        "seq": (last["seq"] + 1) if last else 1,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event,
        "actor": actor,
        "details": details,
        "prev_hash": last["hash"] if last else GENESIS_HASH,
    }
    entry["hash"] = entry_hash(entry)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(canonical(entry) + "\n")
    return entry


def verify_log(out_dir: str | Path) -> tuple[bool, str]:
    """Check the whole chain, then the final brief. Returns (ok, message).

    The message names the first broken line ("line 3: ...") or says what passed.
    """
    out_dir = Path(out_dir)
    path = out_dir / LOG_NAME
    if not path.exists():
        return False, f"no {LOG_NAME} in {out_dir}"

    previous = GENESIS_HASH
    last_finalized = None
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return False, f"line {number}: not valid JSON"
        if not isinstance(entry, dict) or "hash" not in entry:
            return False, f"line {number}: not an audit entry"
        if line != canonical(entry):
            return False, f"line {number}: text was changed (not in the form it was written in)"
        if entry.get("seq") != number:
            return False, f"line {number}: seq is {entry.get('seq')}, expected {number}"
        if entry.get("prev_hash") != previous:
            return False, f"line {number}: prev_hash does not match the hash of line {number - 1}"
        if entry_hash(entry) != entry["hash"]:
            return False, f"line {number}: content does not match its hash"
        previous = entry["hash"]
        if entry.get("event") == "finalized":
            last_finalized = (number, entry)

    message = f"OK: {len(lines)} entries, hash chain intact"
    if last_finalized:
        number, entry = last_finalized
        brief = out_dir / FINAL_BRIEF_NAME
        expected = entry["details"].get("final_brief_sha256")
        if not brief.exists():
            return False, f"{FINAL_BRIEF_NAME} is missing (finalized in line {number})"
        if sha256_file(brief) != expected:
            return False, f"{FINAL_BRIEF_NAME} was changed after finalizing (hash recorded in line {number})"
        message += f"; {FINAL_BRIEF_NAME} matches line {number}"
    return True, message

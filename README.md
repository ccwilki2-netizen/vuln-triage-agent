# Vuln Triage Agent

Given a company's list of software, this tool finds which of those products have
vulnerabilities that attackers are actively exploiting, checks whether the installed
version is actually affected, and ranks the results with a score you can explain
line by line. The sample company, "Lakeshore Credit Union", is fictional.

Stage 1 (plain Python) produces the ranked findings. Stage 2 adds a small LangGraph
workflow where Claude explains the top findings and drafts a client brief, and code
checks every CVE, asset, score and band in it. A human approval step comes in stage 3.

## How to run

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# live: downloads the feeds (cached in cache/; NVD is slow on purpose, see below)
.venv/bin/python -m vulntriage run --inventory data/sample_inventory.csv --out out/

# offline: uses the saved feed snapshot in data/snapshots/, no network
.venv/bin/python -m vulntriage run --inventory data/sample_inventory.csv --out out/ --offline

# tests (never use the network)
.venv/bin/python -m pytest -q
```

Options: `--refresh` ignores the cache, `--save-snapshot` overwrites the offline
snapshot with the current live data. Output: `out/findings.json` (every field) and
`out/findings.md` (ranked table), plus a 10-line summary in the terminal.
Exit codes: 0 ok, 1 run failed (bad inventory, feed down, no snapshot), 2 bad arguments.

## Data sources (public, no account needed)

| Feed | What it gives us | Link |
|---|---|---|
| CISA KEV | vulnerabilities attackers are using now, ransomware use, CISA due date | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| FIRST EPSS | probability of exploitation in the next 30 days | https://www.first.org/epss/api |
| NIST NVD | CVSS severity and the affected version ranges | https://nvd.nist.gov/developers/vulnerabilities |

Caching: KEV and EPSS for 24 hours, NVD for 7 days (`cache/`). NVD allows about
5 requests per 30 seconds without a key, so the tool waits 6.5 s between NVD calls,
retries once after 30 s on a "slow down" or server error, and only asks about CVEs
that matched the inventory. Text inside the feeds is stored as data and never acted on.

## How it works

1. `inventory.py` loads and checks the CSV.
2. `matching.py` matches assets to KEV entries by vendor + product name, after
   normalizing (lower case, no punctuation) and applying `data/aliases.json`
   (e.g. "Microsoft Exchange Server" = "Exchange Server").
3. For matched CVEs only, EPSS and NVD are fetched. The asset version is compared with
   NVD's vulnerable ranges for that same product: `affected`, `not_affected` or `unknown`.
4. `scoring.py` gives each finding a 0-100 score; `report.py` writes the outputs.

## The score

| Part | Points | Meaning |
|---|---|---|
| kev | 30 | listed in CISA KEV (true for every finding) |
| ransomware | +10 | CISA says it is known to be used in ransomware |
| epss | EPSS x 20 | chance of exploitation in the next 30 days (0-1) |
| severity | CVSS / 10 x 15 | how bad a successful attack is |
| criticality | (criticality - 1) / 4 x 15 | how important the asset is (1-5) |
| exposure | 10 | the asset is reachable from the internet |

Maximum 100. Missing data adds 0 points. Bands: **P1** (75+) fix now, **P2** (55-74)
fix this week, **P3** (below 55) schedule. If the KEV due date has passed, the finding
shows `overdue: true`, but this adds no points. Weights live in one dict (`WEIGHTS` in
`scoring.py`). Every finding carries its `score_breakdown`.

## Version status and bands

NVD describes vulnerable versions either as ranges ("7.2.0 up to, not including,
7.2.7") or as a list of exact versions ("6.5 update a", "6.7", ...). Each finding
gets one of four statuses:

| Status | Meaning | Band |
|---|---|---|
| affected | the version is inside a vulnerable range, or equals a listed vulnerable version | P1 / P2 / P3 by score |
| unknown | the data cannot settle it (see below) | P1 / P2 / P3 by score, flagged for the analyst |
| not_listed | NVD names specific versions and this one is not among them: probably not affected | REVIEW (score kept for sorting), flagged for the analyst |
| not_affected | NVD describes the vulnerable versions with at least one range, and the version is outside every line | suppressed (score 0, kept so you can see why) |

The report lists P1, P2, P3, then REVIEW, then suppressed.

Versions are read tolerantly: standard versions use Python's `packaging` rules; others
are split into numbers and letters (`22.7R2.3` -> 22, 7, r, 2, 3; `14.1-47.46` -> 14, 1,
47, 46). Numbers-only versions can be ordered; when letters are involved, only an
identical version counts as equal and any other comparison is undecided.

## "Needs analyst judgment"

The tool never guesses. A finding is flagged `needs_analyst_judgment: true`, with a
one-line `judgment_reason`, when:

- the status is `unknown`: NVD has no lines for that product, a comparison involving
  letters cannot be decided, NVD names a version with an update level that cannot be
  mapped to the asset's build number (e.g. NVD "7.0 update1" vs asset "7.0.3"), or the
  inventory and NVD number the product differently (asset `15.2.1258.12` vs NVD Exchange
  "2013 / 2016 / 2019"; detected when the first numbers differ more than tenfold);
- the status is `not_listed` (an analyst confirms against the vendor advisory); or
- the EPSS or CVSS score is missing (it then adds 0 points, which may understate risk).

## Stage 2: the brief (LangGraph + Claude)

```
collect -> select -> analyst -> writer -> verify --(no issues)-----------------> finish
                                  ^          |
                                  +----------+ (issues, fewer than 2 revisions)
                                             +--(issues after 2 revisions)----> finish (needs_human)
```

| Node | What it does | Model? |
|---|---|---|
| collect | runs stage 1 (offline or live) and loads the findings | no |
| select | top N active findings (P1/P2/P3) by score, ties by CVE id then asset id; counts REVIEW and suppressed | no |
| analyst | one request for all selected findings: why it matters for this asset, recommended action, the question for the analyst, confidence | yes |
| writer | drafts the brief in Markdown from the analyses and the computed numbers | yes |
| verify | code checks first, then one model check for unsupported claims | code + model |
| finish | writes `out/brief.md`, `out/analysis.json`, appends to `out/run_log.jsonl` | no |

The code checks in `verify` are: every CVE id in the brief is a selected finding;
every asset id exists in the inventory; every score and band shown equals the computed
one; P1 findings sit under "Fix now" and P2 under "This week"; every selected P1 and
every finding needing judgment is mentioned with its asset id; the line "Draft for
analyst review: not final until approved." is present exactly once; the model wrote no
method or sources section of its own; there is no analysis for a
finding that was not selected. If anything is wrong, the issues go back to the writer
(at most 2 revisions). Still wrong after that: status `needs_human`, and the open
issues are added to the brief under "Review notes".

Code is in `src/vulntriage/agents/`: `graph.py` (state, nodes, edges), `model.py`
(`ClaudeModel` and `FakeModel`), `prompts.py`, `schemas.py` (the answer shapes),
`verify.py`, `basic_brief.py` (a brief built by code alone), `credentials.py`, `config.py`.

### How to run

```bash
# free: the fake model builds deterministic output, no API calls, no key needed
.venv/bin/python -m vulntriage brief --inventory data/sample_inventory.csv --out out/ --offline --dry-run

# live: calls Claude (claude-opus-5-5 by default)
.venv/bin/python -m vulntriage brief --inventory data/sample_inventory.csv --out out/ --offline --top 8
```

Options: `--top` (default 10), `--model` (or the env var `VULNTRIAGE_MODEL`), `--max-cost`
(default 1.00 dollars). The API key comes from `ANTHROPIC_API_KEY` or, if that is unset,
from the file named by `VULNTRIAGE_KEY_FILE` (default `~/.config/vulntriage/anthropic_api_key`).

Cost: the live check (`--offline --top 8`, 5 model calls including one revision) used
49,008 input and 10,777 output tokens, about $0.41 at $4 / $20 per million tokens, and
took about 90 seconds. A run without a revision makes 3 calls. The brief it produced is
in `docs/sample_brief.md`.

### Guardrails

- **The model never decides a score, band or version status.** Code computes them; the
  model only explains and drafts, and code checks what it wrote.
- **The method is written by code.** The "Method and sources" section and the "not final"
  line are generated from the real weights in `scoring.py` and appended after every draft,
  so the model cannot misdescribe the scoring; a method section the model writes itself is
  reported as an issue and removed in the revision.
- **Feed text is data, not instructions.** KEV names, descriptions and required actions,
  and the inventory's asset names and teams, are sent only inside one `<feed_data>` JSON
  block. The system prompts say that anything in it is data, and that instructions found
  there must be reported, not followed. A closing tag inside the data is escaped, so the
  data cannot end the block early.
- **No tools.** The model cannot fetch, write files or change anything; it only returns text.
- **Checked answers.** Answers use structured outputs (`client.beta.messages.parse` with
  pydantic models). An answer that does not validate, is cut off, or is missing a field
  becomes an issue, not a crash.
- **Refusals.** Requests opt into the API's server-side fallback (`fallbacks="default"`),
  which retries a declined request once on the model Anthropic recommends for that case.
  If the final answer is still a refusal, the affected items say "model declined: analyst
  must write this item" (for the writer, the code-built brief is used) and the run carries on.
  There is no retry loop.
- **Cost guard.** `--top` caps how many findings are sent. Before each call the tool adds
  the money already spent to a worst-case estimate for the next call (input size plus the
  full output allowance); if that passes `--max-cost`, it stops and writes what it has,
  with status `needs_human`.
- **Secrets.** The key goes to the SDK client and nowhere else: never printed, logged,
  written to `out/` or put in a prompt. A test checks this with a fake key.
- **Run log.** `out/run_log.jsonl` gets one line per model call (node, model, tokens,
  estimated cost, stop reason, request id), one per node (duration) and a summary line.
  Prompts are not logged.

## Stage 1 limits

- Matching is by name only. A product renamed in KEV needs an alias entry.
- Version reading is generic, not vendor-specific: update names such as "update1"
  are never mapped to build numbers, and different numbering schemes (Exchange builds
  vs years) are left to the analyst.
- `not_listed` trusts that NVD's list of exact versions is complete; that is why it is
  a REVIEW item and not suppressed.
- NVD ranges are read per product (CPE product name); conditions such as "only when
  running on X" are ignored, and only lines marked vulnerable are used.
- One finding per asset and CVE; no deduplication across assets.
- The offline snapshot holds only the CVEs this sample inventory needs, plus 50 other
  KEV entries; it is not the full catalog.
- No human review step and no audit log yet (stage 3).

## Stage 2 limits

- The verifier reads scores and bands from table columns named Score and Band, from
  "score 87.4" or "87.4/100", and from P1/P2/P3 on a line about one finding. A number
  written another way is left to the model check.
- Asset names are not checked by code (only asset ids); the model check covers them.
- When an answer fails validation, its token use is unknown, so the cost log books the
  worst case for that call.
- Any warning the analyst raises about the feed data makes the status `needs_human`, on
  purpose: a person should read it.

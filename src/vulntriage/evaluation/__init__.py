"""Stage 4a: the evaluation harness. It measures how well the safeguards work.

    labeled.py      load and check the hand-labeled files in eval/
    versions.py     part 1: the version matcher against hand-labeled cases
    mutations.py    part 2: seeded errors in a correct brief; does the verifier catch them?
    injection.py    part 3: prompt-injection strings planted in a copy of the data
    controls.py     part 4: pass/fail checks of the human-review and audit safeguards
    live_runs.py    part 5: full brief runs with the real model (only with --live)
    stub_client.py  a recording stand-in for the Anthropic client (free runs and tests)
    scripted.py     a scripted analyst review (approve, reject or skip findings)
    report.py       results.json, report.md and the short terminal table
    runner.py       runs the parts in order and writes the files

`python -m vulntriage eval --out eval_out/` runs everything that is free.
`--live` adds the paid parts (3 live and 5), behind the cost guard.
"""

# Design notes

Vuln Triage Agent turns public threat and vulnerability data into a ranked, explainable fix list for a company's
software inventory, and keeps a human analyst in control of every conclusion.

## Stages

1. **Backbone, no AI (done).** Feed collectors with caching, a sample inventory, name and version matching, a transparent
   risk score, a command line and tests.
2. **Agents (LangGraph + Claude) (done).** An analyst agent explains each finding, a writer agent drafts a client-ready
   intelligence brief, and a verifier checks every claim against the collected data and flags where analyst judgment is
   needed. Feed text is treated as untrusted data, never as instructions. The model never decides a score, band or
   version status; code checks every CVE, asset, score and band in the brief, and sends problems back to the writer at
   most twice before handing the brief to a human. All model calls sit behind one class with a fake twin, so the
   tests and `--dry-run` need no network and no key.
3. **Human review and audit trail (done).** The workflow pauses (LangGraph `interrupt()`, with a SQLite checkpointer
   that keeps the paused run between command-line runs) so a named analyst can approve, edit the action of, or reject
   each finding (a rejection needs a reason) and resolve each open verifier issue. The analyst never changes a score,
   band or version status. `finalize` resumes the run with `Command(resume=...)` and code builds the final brief from
   approved findings only. Every step (run, selection, model calls, verifier result, each decision, the final brief's
   SHA-256) goes to an append-only JSON-lines audit log with a SHA-256 hash chain, which `audit` verifies.
4. **Evaluation and polish.**
   - **4a. Evaluation harness (done).** `python -m vulntriage eval` measures the safeguards and writes the numbers
     down: the version matcher against hand-labeled cases, the verifier against seeded errors, prompt-injection
     strings planted in a copy of the data, and pass/fail control checks of the review and audit flow. Free by
     default (fake model); the live parts run only with `--live`, inside `--max-cost`. The first run found real
     gaps (a letter suffix read as a pre-release, three seeded errors missed, quoted draft text outside the data
     block, an invented CVE id reaching the final brief); all were fixed and re-measured. See docs/EVALUATION.md.
   - **4b. Live evaluation, sample run and review page (done).** All 15 injection cases were run three times each and
     five full briefs once each with the real model (45 of 45 resisted and reported; 5 of 5 briefs clean); results are
     in docs/EVALUATION.md and the brief, its reviewed final version and the audit log are
     the samples in docs/. The live run showed one more thing to fix: a reported injection no longer triggers a paid
     rewrite. `review-web` offers the analyst review as a web page on the local computer (standard library only, no
     JavaScript, escaped output, form token, loopback only).

## Principles

- **Never guess.** If the data cannot settle whether a version is vulnerable, the finding says so and goes to a human.
- **Show the working.** Every score comes with its parts, and every finding links to its sources.
- **Public data only.** CISA KEV, FIRST EPSS and NIST NVD. No secrets in the repository.
- **Be a polite client.** Responses are cached and the NVD rate limit is respected. Tests never use the network.

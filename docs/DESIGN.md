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
3. **Human review and audit trail.** The workflow pauses so an analyst can approve, edit or reject each finding. Every
   decision goes to an append-only log, and the final report is built only from approved findings.
4. **Evaluation and polish.** Tests for the agents, including prompt-injection cases, plus a small web review page.

## Principles

- **Never guess.** If the data cannot settle whether a version is vulnerable, the finding says so and goes to a human.
- **Show the working.** Every score comes with its parts, and every finding links to its sources.
- **Public data only.** CISA KEV, FIRST EPSS and NIST NVD. No secrets in the repository.
- **Be a polite client.** Responses are cached and the NVD rate limit is respected. Tests never use the network.

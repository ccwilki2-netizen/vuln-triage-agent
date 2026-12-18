"""The analyst review as a small web page on this computer (same rules as the terminal).

`python -m vulntriage review-web --out out/ --analyst "<name>"` starts a web server
and prints its address. The page lists every covered finding and every open issue,
each with a small form. Saving a form calls the same functions as the terminal
review (review.decide_finding, review.resolve_issue) and the Finalize button calls
graph.finalize_review. So the rules, review.json and the audit log are identical:
the page is only another way to type the answers.

Safety choices (the page shows feed text, which is untrusted):
- every value is HTML-escaped before it goes into the page;
- the page has no JavaScript, and a Content-Security-Policy header forbids scripts;
- the server listens on 127.0.0.1 only and answers only requests addressed to that
  address (the Host header check stops "DNS rebinding");
- every form carries a random token made at start-up; a POST without it is refused,
  so another web page open in the same browser cannot submit decisions;
- one request at a time (plain HTTPServer), so two saves can never collide;
- standard library only: nothing new to install.
"""

import html
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from vulntriage import audit
from vulntriage.agents.graph import finalize_review
from vulntriage.review import (
    ReviewError, approval_problem, decide_finding, label, load_review, missing_items, resolve_issue,
)

HOST = "127.0.0.1"
MAX_FORM_BYTES = 100_000
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

CSS = """
:root { --bg: #f6f7f9; --card: #ffffff; --text: #1b1f24; --muted: #57606a; --line: #d0d7de;
        --accent: #0b5cad; --ok: #1a7f37; --no: #b42318; --warn-bg: #fff4d6; --warn: #7a4d00; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1318; --card: #171c23; --text: #e6edf3; --muted: #9aa5b1; --line: #2d353f;
          --accent: #6cb0f5; --ok: #56c271; --no: #ff8a80; --warn-bg: #3a2f10; --warn: #f2cc60; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
       font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 60rem; margin: 0 auto; padding: 1.25rem 1rem 4rem; }
h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
h2 { font-size: 1.15rem; margin: 2rem 0 .75rem; }
h3 { font-size: 1rem; margin: 0 0 .5rem; overflow-wrap: anywhere; }
p { margin: .35rem 0; overflow-wrap: anywhere; }
.muted { color: var(--muted); }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 8px;
        padding: 1rem; margin: 0 0 1rem; }
.facts span { display: inline-block; margin-right: 1rem; font-variant-numeric: tabular-nums; }
.band { font-weight: 700; }
.message { border-left: 4px solid var(--accent); }
.warning { background: var(--warn-bg); color: var(--warn); border-radius: 6px; padding: .5rem .75rem; }
.approved { color: var(--ok); font-weight: 600; }
.rejected { color: var(--no); font-weight: 600; }
form { margin-top: .75rem; border-top: 1px solid var(--line); padding-top: .75rem; }
form.plain { margin-top: 0; border-top: 0; padding-top: 0; }
details { margin-top: .75rem; }
summary { cursor: pointer; color: var(--accent); font-weight: 600; }
fieldset { border: 0; padding: 0; margin: 0 0 .5rem; }
label { display: block; margin: .5rem 0 .2rem; }
label.choice { display: inline-block; margin-right: 1.25rem; }
textarea { width: 100%; min-height: 3.2rem; padding: .5rem; font: inherit; color: var(--text);
           background: var(--bg); border: 1px solid var(--line); border-radius: 6px; }
button { font: inherit; font-weight: 600; padding: .5rem 1rem; margin-top: .6rem; border-radius: 6px;
         border: 1px solid var(--accent); background: var(--accent); color: var(--card); cursor: pointer; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: .35rem 0; font: inherit; }
"""


def esc(value) -> str:
    """Make any value safe to put inside the page (text or attribute)."""
    return html.escape(str(value if value is not None else ""), quote=True)


# --- building the page (pure functions: review dict in, HTML text out) ------------------------

def finding_card(item: dict, token: str, finalized: bool) -> str:
    warning = approval_problem(item, "")
    parts = [
        f'<section class="card" id="{esc(item["cve_id"])}-{esc(item["asset_id"])}">',
        f"<h3>{esc(label(item))} {esc(item['asset_name'])}</h3>",
        f'<p class="facts"><span class="band">{esc(item["band"])}</span><span>score {esc(item["score"])}</span>'
        f"<span>version status: {esc(item['version_status'])}</span></p>",
        f"<p><strong>Why:</strong> {esc(item['why'])}</p>",
        f"<p><strong>Agent's action:</strong> {esc(item['action'])}</p>",
    ]
    if item["question"]:
        parts.append(f"<p><strong>Question for you:</strong> {esc(item['question'])}</p>")
    if warning:
        parts.append(f'<p class="warning">{esc(warning)}.</p>')
    if item["decision"]:
        parts.append(f'<p><span class="{esc(item["decision"])}">{esc(item["decision"].capitalize())}</span> '
                     f'<span class="muted">by {esc(item["decided_by"])} at {esc(item["decided_at"])}</span></p>')
        if item["action_override"]:
            parts.append(f"<p><strong>Your action:</strong> {esc(item['action_override'])}</p>")
        if item["note"]:
            parts.append(f"<p><strong>Your note:</strong> {esc(item['note'])}</p>")
    if not finalized:
        note_label = ("Your answer to the question (required to approve)" if item["needs_analyst_judgment"]
                      else "Note (a reason is required to reject)")
        form = (
            '<form method="post" action="/decide">'
            f'<input type="hidden" name="token" value="{esc(token)}">'
            f'<input type="hidden" name="cve_id" value="{esc(item["cve_id"])}">'
            f'<input type="hidden" name="asset_id" value="{esc(item["asset_id"])}">'
            "<fieldset><legend>Decision</legend>"
            '<label class="choice"><input type="radio" name="decision" value="approved" required> Approve</label>'
            '<label class="choice"><input type="radio" name="decision" value="rejected"> Reject</label>'
            "</fieldset>"
            "<label>Your own action text (optional: replaces the agent's)"
            f'<textarea name="action_override">{esc(item["action_override"])}</textarea></label>'
            f'<label>{esc(note_label)}<textarea name="note">{esc(item["note"])}</textarea></label>'
            '<button type="submit">Save decision</button></form>')
        # A decided finding keeps its form folded away (plain HTML <details>, no script needed).
        parts.append(f"<details><summary>Change this decision</summary>{form}</details>"
                     if item["decision"] else form)
    parts.append("</section>")
    return "\n".join(parts)


def issue_card(item: dict, token: str, finalized: bool) -> str:
    parts = [
        f'<section class="card" id="issue-{esc(item["id"])}">',
        f"<h3>Issue {esc(item['id'])} [{esc(item['kind'])}]</h3>",
        f"<p>{esc(item['text'])} <span class=\"muted\">({esc(item['where'])})</span></p>",
    ]
    if item["resolution"]:
        parts.append(f'<p><span class="approved">{esc(item["resolution"].capitalize())}</span> '
                     f'<span class="muted">by {esc(item["decided_by"])} at {esc(item["decided_at"])}</span>: '
                     f"{esc(item['note'])}</p>")
    if not finalized:
        parts.append(
            '<form method="post" action="/resolve">'
            f'<input type="hidden" name="token" value="{esc(token)}">'
            f'<input type="hidden" name="id" value="{esc(item["id"])}">'
            "<fieldset><legend>Resolution</legend>"
            '<label class="choice"><input type="radio" name="resolution" value="resolved" required> Resolved</label>'
            '<label class="choice"><input type="radio" name="resolution" value="accepted"> Accepted</label>'
            "</fieldset>"
            f'<label>Note (required)<textarea name="note">{esc(item["note"])}</textarea></label>'
            '<button type="submit">Save</button></form>')
    parts.append("</section>")
    return "\n".join(parts)


def render_page(review: dict, analyst: str, token: str, message: str = "", finalized: bool = False) -> str:
    """The whole review page as HTML."""
    findings, issues = review["findings"], review["issues"]
    decided = sum(bool(f["decision"]) for f in findings)
    resolved = sum(bool(i["resolution"]) for i in issues)
    open_items = missing_items(dict(review, analyst=review.get("analyst") or analyst))
    body = [
        "<h1>Analyst review</h1>",
        f'<p class="muted">Run {esc(review.get("run_id", ""))}. Reviewing as <strong>{esc(analyst)}</strong>. '
        "Scores, bands and version statuses are computed by code and cannot be changed here.</p>",
    ]
    if message:
        body.append(f'<section class="card message" role="status"><pre>{esc(message)}</pre></section>')
    body.append(f"<p>{decided} of {len(findings)} findings decided, "
                f"{resolved} of {len(issues)} open issues answered.</p>")
    if finalized:
        body.append('<section class="card"><p class="approved">This review is finalized.</p>'
                    '<p><a href="/final_brief.md">Open the final brief</a></p></section>')
    else:
        body.append(
            '<section class="card"><form class="plain" method="post" action="/finalize">'
            f'<input type="hidden" name="token" value="{esc(token)}">'
            + (f"<p>Still open: {len(open_items)}. Finalize will list them.</p>" if open_items
               else "<p>Everything is decided.</p>")
            + '<button type="submit">Finalize and write the final brief</button></form></section>')
    body.append("<h2>Findings</h2>")
    body += [finding_card(f, token, finalized) for f in findings]
    body.append("<h2>Open issues from the checks</h2>")
    body += [issue_card(i, token, finalized) for i in issues] or ['<p class="muted">None.</p>']
    return ("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>Analyst review</title><link rel=\"stylesheet\" href=\"/style.css\"></head>"
            "<body><main>\n" + "\n".join(body) + "\n</main></body></html>\n")


# --- acting on a submitted form (same functions as the terminal review) -----------------------

def apply_form(out_dir: Path, analyst: str, path: str, form: dict) -> str:
    """Do what one submitted form asks. Returns the message to show; raises ReviewError."""
    if path == "/finalize":
        state = finalize_review(out_dir)
        decisions = [f["decision"] for f in state["review"]["findings"]]
        return (f"Final brief approved by {state['review']['analyst']} on {state['approved_at']}: "
                f"{decisions.count('approved')} approved, {decisions.count('rejected')} rejected.")
    review = load_review(out_dir)
    if review.get("status") == "finalized":
        raise ReviewError("this review is already finalized")
    if path == "/decide":
        key = (form.get("cve_id", ""), form.get("asset_id", ""))
        item = next((f for f in review["findings"] if (f["cve_id"], f["asset_id"]) == key), None)
        if item is None:
            raise ReviewError("that finding is not in this review")
        decide_finding(out_dir, review, item, analyst, form.get("decision", ""),
                       form.get("note", ""), form.get("action_override", ""))
        return f"Saved: {label(item)} {item['decision']}."
    if path == "/resolve":
        item = next((i for i in review["issues"] if i["id"] == form.get("id")), None)
        if item is None:
            raise ReviewError("that issue is not in this review")
        resolve_issue(out_dir, review, item, analyst, form.get("resolution", ""), form.get("note", ""))
        return f"Saved: {label(item)} {item['resolution']}."
    raise ReviewError("unknown form")


# --- the web server ------------------------------------------------------------------------------

class ReviewHandler(BaseHTTPRequestHandler):
    """Serves the page and takes the forms. The server object carries out_dir, analyst, token."""

    def log_message(self, *args) -> None:  # keep the terminal quiet
        pass

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8",
              location: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self) -> bool:
        """Only answer requests addressed to this server's own address."""
        return self.headers.get("Host", "") in (f"{HOST}:{self.server.server_port}",
                                                f"localhost:{self.server.server_port}")

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._send(403, "Forbidden: wrong Host header\n", "text/plain; charset=utf-8")
        out_dir = self.server.out_dir
        final = out_dir / audit.FINAL_BRIEF_NAME
        if self.path == "/style.css":
            return self._send(200, CSS, "text/css; charset=utf-8")
        if self.path == "/final_brief.md" and final.exists():
            return self._send(200, final.read_text(encoding="utf-8"), "text/plain; charset=utf-8")
        if self.path != "/":
            return self._send(404, "Not found\n", "text/plain; charset=utf-8")
        message, self.server.message = self.server.message, ""
        try:
            review = load_review(out_dir)
        except ReviewError as error:
            return self._send(500, f"{error}\n", "text/plain; charset=utf-8")
        page = render_page(review, self.server.analyst, self.server.token, message,
                           finalized=review.get("status") == "finalized")
        self._send(200, page)

    def do_POST(self) -> None:
        if not self._host_ok():
            return self._send(403, "Forbidden: wrong Host header\n", "text/plain; charset=utf-8")
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_FORM_BYTES:
            return self._send(413, "Form too large\n", "text/plain; charset=utf-8")
        fields = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"), keep_blank_values=True)
        form = {name: values[0] for name, values in fields.items()}
        if not secrets.compare_digest(form.get("token", ""), self.server.token):
            return self._send(403, "Forbidden: missing or wrong form token\n", "text/plain; charset=utf-8")
        try:
            self.server.message = apply_form(self.server.out_dir, self.server.analyst, self.path, form)
        except ReviewError as error:
            self.server.message = f"Not saved: {error}"
        self._send(303, "", location="/")  # back to the page, which shows the message once


def make_server(out_dir: str | Path, analyst: str, port: int = 0) -> HTTPServer:
    """A ready server (not yet serving) on 127.0.0.1. Port 0 lets the system pick a free port."""
    out_dir = Path(out_dir)
    load_review(out_dir)  # fail early, with a clear message, if there is nothing to review
    if not " ".join(str(analyst).split()):
        raise ReviewError("an analyst name is required")
    server = HTTPServer((HOST, port), ReviewHandler)
    server.out_dir, server.analyst = out_dir, " ".join(str(analyst).split())
    server.token, server.message = secrets.token_urlsafe(32), ""
    return server


def serve(out_dir: str | Path, analyst: str, port: int = 8765) -> None:
    """Run the review page until Ctrl-C."""
    server = make_server(out_dir, analyst, port)
    print(f"Review page: http://{HOST}:{server.server_port}/  (this computer only; Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped. Every saved answer is in review.json and the audit log.")
    finally:
        server.server_close()

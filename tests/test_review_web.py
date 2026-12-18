"""The review web page: same rules as the terminal review, and safe to show feed text.

No network beyond this computer's loopback address, no key: a dry run with FakeModel is
paused at the review, and a real server on 127.0.0.1 (a free port) answers real requests.
"""

import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest
from test_agents import run_with
from test_review import ANSWER, P1, P3

from vulntriage import audit
from vulntriage.__main__ import main
from vulntriage.agents.model import FakeModel
from vulntriage.review import ReviewError, load_review
from vulntriage.review_web import make_server, render_page


@pytest.fixture
def site(tmp_path):
    """A paused dry run and its review page, served on a free port."""
    run_with(FakeModel(), tmp_path)
    server = make_server(tmp_path, "Web Analyst")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield tmp_path, server, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def get(url, host=None):
    request = urllib.request.Request(url, headers={"Host": host} if host else {})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status, dict(response.headers), response.read().decode("utf-8")


def post(base, path, fields):
    """Submit a form; urllib follows the redirect, so this returns the page with its message."""
    data = urllib.parse.urlencode(fields).encode("utf-8")
    with urllib.request.urlopen(urllib.request.Request(base + path, data=data), timeout=10) as response:
        return response.status, response.read().decode("utf-8")


def test_page_lists_every_finding_and_sends_the_safety_headers(site):
    _, server, base = site
    status, headers, page = get(base + "/")
    assert status == 200 and "CVE-2099-0001 on T-1" in page and "CVE-2099-0002 on T-3" in page
    assert "0 of 2 findings decided" in page and "Question for you:" in page
    assert "<script" not in page.lower() and server.token in page
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_a_form_without_the_token_or_with_another_host_is_refused(site):
    out, server, base = site
    fields = {"cve_id": P1[0], "asset_id": P1[1], "decision": "approved"}
    for token in ("", "wrong"):
        with pytest.raises(urllib.error.HTTPError) as error:
            post(base, "/decide", dict(fields, token=token))
        assert error.value.code == 403
    with pytest.raises(urllib.error.HTTPError) as error:
        get(base + "/", host="evil.example")
    assert error.value.code == 403
    assert load_review(out)["findings"][0]["decision"] == ""  # nothing was saved


def test_review_and_finalize_through_the_page(site):
    out, server, base = site
    token = server.token
    # A rejection without a reason is not saved, and the page says why.
    _, page = post(base, "/decide", {"token": token, "cve_id": P1[0], "asset_id": P1[1], "decision": "rejected"})
    assert "Not saved" in page and "a rejection needs a reason" in page
    # Finalizing too early lists what is missing.
    _, page = post(base, "/finalize", {"token": token})
    assert "cannot finalize yet" in page and "no decision" in page

    _, page = post(base, "/decide", {"token": token, "cve_id": P1[0], "asset_id": P1[1], "decision": "approved",
                                      "action_override": "Isolate, then patch.", "note": "Owner agreed."})
    assert "Saved: CVE-2099-0001 on T-1 approved." in page and "1 of 2 findings decided" in page
    post(base, "/decide", {"token": token, "cve_id": P3[0], "asset_id": P3[1], "decision": "approved",
                           "note": ANSWER})
    _, page = post(base, "/finalize", {"token": token})
    assert "Final brief approved by Web Analyst" in page and "This review is finalized." in page
    assert 'action="/decide"' not in page  # no forms after finalizing

    p1 = load_review(out)["findings"][0]
    assert (p1["decision"], p1["action_override"], p1["decided_by"]) == ("approved", "Isolate, then patch.", "Web Analyst")
    final = (out / "final_brief.md").read_text()
    assert "Isolate, then patch. (analyst edit)" in final and "Final: approved by Web Analyst." in final
    assert audit.verify_log(out)[0]  # same audit log as the terminal review
    assert get(base + "/final_brief.md")[2] == final
    _, page = post(base, "/decide", {"token": token, "cve_id": P1[0], "asset_id": P1[1], "decision": "rejected",
                                      "note": "too late"})
    assert "already finalized" in page


def test_feed_text_is_escaped_in_the_page(site):
    out, _, _ = site
    review = load_review(out)
    attack = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'
    for field in ("asset_name", "why", "action", "question", "note", "action_override"):
        review["findings"][1][field] = attack
    review["issues"] = [{"id": "I1", "kind": attack, "text": attack, "where": attack, "resolution": "",
                         "note": "", "decided_by": "", "decided_at": "", "unverified_cves": []}]
    page = render_page(review, attack, "token")
    assert "<script>" not in page and "<img" not in page
    assert page.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 8


def test_page_shows_the_warning_for_a_cve_outside_the_run(site):
    out, _, _ = site
    review = load_review(out)
    review["findings"][0]["unverified_cves"] = ["CVE-2098-7777"]
    page = render_page(review, "Web Analyst", "token")
    assert 'class="warning"' in page and "CVE-2098-7777, which is not in this run&#x27;s data" in page


def test_review_web_needs_a_review_and_a_name(tmp_path, capsys):
    assert main(["review-web", "--out", str(tmp_path), "--analyst", "Ann"]) == 1
    assert "run the brief command first" in capsys.readouterr().err
    run_with(FakeModel(), tmp_path)
    with pytest.raises(ReviewError, match="analyst name"):
        make_server(tmp_path, "   ")

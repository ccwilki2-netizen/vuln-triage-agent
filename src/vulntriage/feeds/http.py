"""The single place where the project talks to the internet.

Every feed goes through `get_json`, so the timeout and the User-Agent are the
same for all of them. The User-Agent is generic on purpose (no personal data).
"""

import requests

TIMEOUT_SECONDS = 30
USER_AGENT = "vuln-triage-agent/0.1"


class FeedError(Exception):
    """Raised when a feed cannot be downloaded. `status` is the HTTP code, or None."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def get_json(url: str, params: dict | None = None) -> dict:
    """Download `url` and return the decoded JSON. Raise FeedError on any failure."""
    try:
        response = requests.get(
            url, params=params, timeout=TIMEOUT_SECONDS, headers={"User-Agent": USER_AGENT}
        )
    except requests.RequestException as error:
        raise FeedError(f"request to {url} failed: {error}") from error
    if response.status_code != 200:
        raise FeedError(f"{url} answered HTTP {response.status_code}", response.status_code)
    try:
        return response.json()
    except ValueError as error:
        raise FeedError(f"{url} did not return JSON") from error

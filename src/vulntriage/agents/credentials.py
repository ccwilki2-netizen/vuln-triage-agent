"""Find the Anthropic API key. It is handed to the SDK client and nowhere else.

Order: the ANTHROPIC_API_KEY env var, then the file named by VULNTRIAGE_KEY_FILE
(default ~/.config/vulntriage/anthropic_api_key). The key is never printed,
logged, written to out/ or put in a prompt. Error messages name the places we
looked, never the value.
"""

import os
from pathlib import Path

from vulntriage.agents.config import DEFAULT_KEY_FILE, KEY_ENV_VAR, KEY_FILE_ENV_VAR


class CredentialsError(Exception):
    """Raised when no API key can be found."""


def load_api_key() -> str:
    """Return the API key from the env var or the key file."""
    value = os.environ.get(KEY_ENV_VAR, "").strip()
    if value:
        return value
    path = Path(os.environ.get(KEY_FILE_ENV_VAR) or DEFAULT_KEY_FILE).expanduser()
    if path.is_file():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    raise CredentialsError(
        f"no API key: set {KEY_ENV_VAR} or put the key in {path} (or use --dry-run)"
    )

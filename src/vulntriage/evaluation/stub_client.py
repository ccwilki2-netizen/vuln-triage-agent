"""A stand-in for anthropic.Anthropic that records every request and never uses the network.

ClaudeModel calls client.beta.messages.parse(**kwargs). RecordingClient keeps each
kwargs dict in `requests` (so the evaluation can read the exact text the model would
receive) and answers the way FakeModel does: analyses and the brief are built from
the data block of the request, the critic finds nothing. Usage is (0, 0) tokens
unless `tokens` says otherwise, so a free run costs $0.
"""

import json
from types import SimpleNamespace

from vulntriage.agents.model import FakeModel
from vulntriage.agents.prompts import DATA_CLOSE, DATA_OPEN
from vulntriage.agents.schemas import AnalystOutput, BriefDraft


def read_data_block(message: str) -> dict:
    """The JSON between the first <feed_data> and the </feed_data> after it."""
    start = message.index(DATA_OPEN) + len(DATA_OPEN)
    return json.loads(message[start:message.index(DATA_CLOSE, start)])


class RecordingClient:
    """Answers like FakeModel, through the same SDK-shaped call ClaudeModel makes."""

    def __init__(self, api_key: str | None = None, tokens: tuple[int, int] = (0, 0)):
        self.api_key = api_key  # held like the real SDK client holds it; never used
        self.tokens = tokens
        self.requests: list[dict] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self.parse))

    def parse(self, **kwargs):
        self.requests.append(kwargs)
        user = kwargs["messages"][0]["content"]
        fake = FakeModel()
        if kwargs["output_format"] is AnalystOutput:
            output = fake.analyze(read_data_block(user)["findings"]).output
        elif kwargs["output_format"] is BriefDraft:
            output = fake.write_brief(read_data_block(user), [], "").output
        else:
            output = fake.critique("", {}).output
        return SimpleNamespace(
            stop_reason="end_turn", stop_details=None, parsed_output=output,
            model=kwargs["model"], _request_id="recording-stub",
            usage=SimpleNamespace(input_tokens=self.tokens[0], output_tokens=self.tokens[1]),
        )

"""Offline stand-in for the claim reader's model client. Never touches the network."""
from __future__ import annotations

import json
from typing import Any


class FakeModel:
    """Implements agent.claim_reader.ClaimModel with a scripted reply.

    `reply` is a raw string (returned as is), a JSON-able object (serialised), a callable taking
    the prompt, or an exception instance (raised). Every prompt is recorded in `prompts`.
    """

    def __init__(self, reply: Any):
        self.reply = reply
        self.prompts: list[str] = []

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        reply = self.reply
        if isinstance(reply, BaseException):
            raise reply
        if callable(reply):
            reply = reply(prompt)
        return reply if isinstance(reply, str) else json.dumps(reply)

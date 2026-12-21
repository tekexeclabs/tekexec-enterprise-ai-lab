"""AI-01: the provider interface. No SDK import here; anthropic_provider.py is the only one."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Protocol

# Short error classes. Never raw exception text.
AUTH = "auth"  # 401: stops every later request in the run
PERMISSION = "permission"  # 403
RATE_LIMIT = "rate-limit"  # 429 after the SDK's retries
TIMEOUT = "timeout"
CONNECTION = "connection"
REFUSAL = "refusal"
MAX_TOKENS = "max-tokens"  # the reply was cut off
NO_TEXT = "no-text"  # no text block in the reply
BAD_REQUEST = "bad-request"  # 400
ERROR_CLASSES = (
    AUTH,
    PERMISSION,
    RATE_LIMIT,
    TIMEOUT,
    CONNECTION,
    REFUSAL,
    MAX_TOKENS,
    NO_TEXT,
    BAD_REQUEST,
)  # fmt: skip  (plus "http-<status>" for other statuses)


@dataclass(frozen=True)
class LLMRequest:
    model: str
    max_tokens: int
    system: str
    user: str
    schema: dict


@dataclass(frozen=True)
class LLMResult:
    """One request's outcome. Usage is filled whenever the API reported it, even on errors."""

    text: str | None  # the JSON text; None when `error` is set
    stop_reason: str  # end_turn | max_tokens | refusal | ... | "" when there was no reply
    input_tokens: int = 0
    output_tokens: int = 0
    latency_s: float = 0.0
    error: str = ""  # one of ERROR_CLASSES or "http-<status>"; "" on success

    @property
    def ok(self) -> bool:
        return not self.error and self.text is not None


class LLMProvider(Protocol):
    def complete(self, request: LLMRequest) -> LLMResult:
        """Never raises for API or network failures: they come back as `error`."""
        ...


@dataclass
class FakeProvider:
    """Test double: plays `replies` in order (an LLMResult, or a callable taking the request)."""

    replies: Sequence[LLMResult | Callable[[LLMRequest], LLMResult]]
    requests: list[LLMRequest] = field(default_factory=list)

    def complete(self, request: LLMRequest) -> LLMResult:
        self.requests.append(request)
        if len(self.requests) > len(self.replies):
            raise AssertionError("FakeProvider: more requests than scripted replies")
        reply = self.replies[len(self.requests) - 1]
        return reply(request) if callable(reply) else reply

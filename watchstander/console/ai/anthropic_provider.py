"""AI-01: the Claude provider. The only module that imports the Anthropic SDK.

- Key: only the environment variable WATCHSTANDER_ANTHROPIC_API_KEY (read by the caller), passed
  explicitly with an explicit base_url. Every ANTHROPIC_* variable is removed from the process
  environment while the client is built (the SDK reads ANTHROPIC_CUSTOM_HEADERS even when the key
  and base URL are given), the SDK loggers are held at WARNING (ANTHROPIC_LOG), and OpenTelemetry
  is off. So ANTHROPIC_* variables have no effect.
- messages.create() with output_config.format (json_schema), not messages.parse(): parse() raises
  on a cut-off reply and loses the usage. Usage is read first, then stop_reason, then the text.
- No temperature or other sampling settings. The SDK retries 408/409/429/5xx itself
  (max_retries from ai.toml).
- Errors come back as a short class (provider.ERROR_CLASSES), never the exception text.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import anthropic
import httpx2

from . import provider as p

KEY_ENV = "WATCHSTANDER_ANTHROPIC_API_KEY"


def _quiet_sdk_logs() -> None:
    for name in ("anthropic", "httpx2", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


_quiet_sdk_logs()  # undo ANTHROPIC_LOG, which the SDK reads when it is imported


@contextmanager
def _without_anthropic_env() -> Iterator[None]:
    saved = {k: os.environ.pop(k) for k in [k for k in os.environ if k.startswith("ANTHROPIC_")]}
    try:
        yield
    finally:
        os.environ.update(saved)


def error_class(exc: BaseException) -> str:
    if isinstance(exc, anthropic.APITimeoutError):
        return p.TIMEOUT
    if isinstance(exc, anthropic.APIConnectionError):
        return p.CONNECTION
    if isinstance(exc, anthropic.AuthenticationError):
        return p.AUTH
    if isinstance(exc, anthropic.PermissionDeniedError):
        return p.PERMISSION
    if isinstance(exc, anthropic.RateLimitError):
        return p.RATE_LIMIT
    if isinstance(exc, anthropic.BadRequestError):
        return p.BAD_REQUEST
    if isinstance(exc, anthropic.APIStatusError):
        return f"http-{exc.status_code}"
    return "error"


class AnthropicProvider:
    def __init__(
        self,
        key: str,
        *,
        base_url: str,
        timeout: float,
        max_retries: int,
        transport: httpx2.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        http_client = anthropic.DefaultHttpxClient(transport=transport) if transport else None
        with _without_anthropic_env():
            self._client = anthropic.Anthropic(
                api_key=key,
                base_url=base_url,
                timeout=timeout,
                max_retries=max_retries,
                http_client=http_client,
                open_telemetry=False,
            )
        _quiet_sdk_logs()
        self._clock = clock

    def __repr__(self) -> str:
        return "AnthropicProvider()"

    def complete(self, request: p.LLMRequest) -> p.LLMResult:
        start = self._clock()
        try:
            resp = self._client.messages.create(
                model=request.model,
                max_tokens=request.max_tokens,
                system=request.system,
                messages=[{"role": "user", "content": request.user}],
                output_config={"format": {"type": "json_schema", "schema": request.schema}},
            )
        except anthropic.APIError as exc:  # every SDK API/network failure
            return p.LLMResult(None, "", latency_s=self._clock() - start, error=error_class(exc))
        latency = self._clock() - start
        usage = resp.usage  # first: a cut-off or refused reply is still billed
        tokens_in = (
            (usage.input_tokens or 0)
            + (getattr(usage, "cache_creation_input_tokens", 0) or 0)
            + (getattr(usage, "cache_read_input_tokens", 0) or 0)
        )
        tokens_out = usage.output_tokens or 0
        stop = str(resp.stop_reason or "")
        base = {
            "stop_reason": stop,
            "input_tokens": tokens_in,
            "output_tokens": tokens_out,
            "latency_s": latency,
        }
        if stop == "refusal":
            return p.LLMResult(None, error=p.REFUSAL, **base)
        if stop == "max_tokens":
            return p.LLMResult(None, error=p.MAX_TOKENS, **base)
        text = next((b.text for b in resp.content if getattr(b, "type", "") == "text"), None)
        if text is None:
            return p.LLMResult(None, error=p.NO_TEXT, **base)
        return p.LLMResult(text, **base)

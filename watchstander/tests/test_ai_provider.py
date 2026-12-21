"""KNOW-08 / AI-01: the Anthropic provider on httpx2.MockTransport. No network."""

from __future__ import annotations

import json
import logging

import httpx2
import pytest

from console.ai import anthropic_provider as ap
from console.ai import provider as p

KEY = "WSFAKE-ANTHROPIC-KEY-0001"  # fake canary (gitleaks marker WSFAKE), never a real key
BASE = "https://api.anthropic.com"
REQ = p.LLMRequest(
    "claude-sonnet-5-5", 8000, "system text", "user text",
    {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
)  # fmt: skip
SECRET_DETAIL = "SERVER-SAID-SOMETHING-PRIVATE"


def message(text='{"ok": 1}', stop="end_turn", tokens=(1200, 3400), content=None) -> dict:
    return {
        "id": "msg_fake",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-5-5",
        "content": [{"type": "text", "text": text}] if content is None else content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": tokens[0], "output_tokens": tokens[1]},
    }


class Server:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def provider(server: Server) -> ap.AnthropicProvider:
    return ap.AnthropicProvider(
        KEY, base_url=BASE, timeout=5.0, max_retries=0, transport=httpx2.MockTransport(server)
    )


def ok(body: dict) -> httpx2.Response:
    return httpx2.Response(200, json=body)


def error(status: int) -> httpx2.Response:
    body = {"type": "error", "error": {"type": "x_error", "message": SECRET_DETAIL}}
    return httpx2.Response(status, json=body)


def test_success_reads_usage_and_text():
    server = Server(ok(message()))
    r = provider(server).complete(REQ)
    assert r.ok and r.text == '{"ok": 1}' and r.stop_reason == "end_turn"
    assert (r.input_tokens, r.output_tokens) == (1200, 3400)


def test_request_body_has_no_sampling_settings_and_uses_json_schema():
    server = Server(ok(message()))
    provider(server).complete(REQ)
    body = json.loads(server.requests[0].content)
    assert set(body) == {"model", "max_tokens", "system", "messages", "output_config"}
    assert body["output_config"] == {"format": {"type": "json_schema", "schema": REQ.schema}}
    assert body["model"] == "claude-sonnet-5-5" and body["max_tokens"] == 8000


def test_cut_off_reply_keeps_usage():
    server = Server(ok(message(text='{"head', stop="max_tokens", tokens=(900, 8000))))
    r = provider(server).complete(REQ)
    assert r.error == p.MAX_TOKENS and r.text is None
    assert (r.input_tokens, r.output_tokens) == (900, 8000)


def test_refusal_keeps_usage():
    server = Server(ok(message(text="", stop="refusal", tokens=(900, 12))))
    r = provider(server).complete(REQ)
    assert r.error == p.REFUSAL and r.output_tokens == 12


def test_reply_without_text_block():
    server = Server(ok(message(content=[])))
    assert provider(server).complete(REQ).error == p.NO_TEXT


@pytest.mark.parametrize(
    ("reply", "expect"),
    [
        (error(400), p.BAD_REQUEST),
        (error(401), p.AUTH),
        (error(403), p.PERMISSION),
        (error(429), p.RATE_LIMIT),
        (error(500), "http-500"),
        (error(529), "http-529"),
        (httpx2.ReadTimeout("slow"), p.TIMEOUT),
        (httpx2.ConnectError("refused"), p.CONNECTION),
    ],
)
def test_error_classes_never_hold_exception_text(reply, expect):
    r = provider(Server(reply)).complete(REQ)
    assert r.error == expect and r.text is None and r.input_tokens == 0
    assert SECRET_DETAIL not in repr(r) and "slow" not in repr(r) and "refused" not in repr(r)


def test_anthropic_environment_has_no_effect(monkeypatch, caplog):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "WSFAKE-WRONG-KEY-0001")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "WSFAKE-WRONG-TOKEN-0001")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://wrong.example.invalid")
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Leak: WSFAKE-LEAK-0001")
    monkeypatch.setenv("ANTHROPIC_PROFILE", "wrong-profile")
    monkeypatch.setenv("ANTHROPIC_LOG", "debug")
    caplog.set_level(logging.DEBUG)
    server = Server(ok(message()))
    assert provider(server).complete(REQ).ok
    req = server.requests[0]
    assert req.url.host == "api.anthropic.com"
    headers = {k.lower(): v for k, v in req.headers.items()}
    assert "x-leak" not in headers
    sent = " ".join(headers.values())
    assert KEY in sent and "WRONG" not in sent
    assert "WSFAKE-LEAK" not in sent
    assert logging.getLogger("anthropic").level == logging.WARNING
    import os

    assert os.environ["ANTHROPIC_API_KEY"] == "WSFAKE-WRONG-KEY-0001"  # restored after use


def test_key_never_in_repr_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    prov = provider(Server(ok(message()), error(401)))
    prov.complete(REQ)
    prov.complete(REQ)
    assert KEY not in repr(prov) and KEY not in caplog.text


def test_fake_provider_plays_replies_in_order():
    fake = p.FakeProvider([p.LLMResult("a", "end_turn"), lambda r: p.LLMResult(r.user, "x")])
    assert fake.complete(REQ).text == "a"
    assert fake.complete(REQ).text == "user text"
    with pytest.raises(AssertionError):
        fake.complete(REQ)

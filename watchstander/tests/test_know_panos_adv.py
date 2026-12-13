"""KNOW-02b: Palo Alto feed fetch, cache and command line. Recorded replies only, no network."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from console.know import cache
from console.know.feeds import panos_adv
from console.know.feeds.panos_adv import FeedError, fetch, main
from tests.conftest import FIXTURES

ADV = FIXTURES / "panos_adv"
P1 = (ADV / "v91_page1.json").read_bytes()
P2 = (ADV / "v91_page2.json").read_bytes()
END = (ADV / "v91_page_end_empty.json").read_bytes()
NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
ARGS = ["--version", "9.1.15-h1", "--platform", "PA-220"]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


def reply(body=b"[]", status=200, ctype="application/json; charset=utf-8", **headers):
    extra = {k.replace("_", "-"): v for k, v in headers.items()}
    return httpx.Response(status, content=body, headers={"content-type": ctype, **extra})


class Feed:
    """Serves pages with ETags. `script` holds one-off replies (or exceptions) sent first."""

    def __init__(self, *bodies: bytes, script=()) -> None:
        self.bodies = bodies or (P1, P2, END)
        self.script = list(script)
        self.requests: list[httpx.Request] = []
        self.sleeps: list[float] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.script:
            step = self.script.pop(0)
            if isinstance(step, Exception):
                raise step
            return step
        page = int(request.url.params.get("page", "1"))
        etag = f'W/"p{page}-{len(self.bodies[page - 1])}"'
        if request.headers.get("if-none-match") == etag:
            return httpx.Response(304, headers={"etag": etag})
        return reply(self.bodies[page - 1], etag=etag)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def fetch(self, known=()):
        return fetch("9.1", known, transport=self.transport, sleep=self.sleeps.append)

    def main(self, tmp_path, *extra: str, now: datetime = NOW) -> int:
        return main(
            [*ARGS, "--cache-dir", str(tmp_path), *extra],
            transport=self.transport,
            sleep=self.sleeps.append,
            now=lambda: now,
        )


def cache_file(tmp_path):
    return tmp_path / "panos_adv" / "PAN-OS_9.1.json"


def edited(page: bytes, adv_id: str, **changes) -> bytes:
    items = json.loads(page)
    next(i for i in items if i["ID"] == adv_id).update(changes)
    return json.dumps(items).encode()


# --- fetch and paging ------------------------------------------------------------------------


def test_pages_until_empty_with_expected_requests():
    feed = Feed()
    pages = feed.fetch()
    assert [len(p.items) for p in pages] == [6, 7, 0]
    assert [str(r.url) for r in feed.requests] == [
        "https://security.paloaltonetworks.com/json?version=PAN-OS%209.1",
        "https://security.paloaltonetworks.com/json?version=PAN-OS%209.1&page=2",
        "https://security.paloaltonetworks.com/json?version=PAN-OS%209.1&page=3",
    ]
    assert {r.method for r in feed.requests} == {"GET"}
    assert {r.headers["user-agent"] for r in feed.requests} == {"know-feed-client/1.0"}
    assert feed.requests[0].extensions["timeout"]["read"] == 20.0
    assert feed.sleeps == []


def test_overlapping_pages_deduplicated(tmp_path, capsys):
    assert Feed().main(tmp_path) == 0
    assert "advisories=12 " in capsys.readouterr().out  # 6 + 7, CVE-2023-0004 on both


def test_page_limit_is_an_error():
    feed = Feed(*[P1] * 25)
    with pytest.raises(FeedError, match="^page-limit$"):
        feed.fetch()
    assert len(feed.requests) == 20


def test_empty_first_page_is_not_a_result(tmp_path):
    assert Feed(END).main(tmp_path) == 2
    assert not cache_file(tmp_path).exists()


def test_304_reuses_cached_pages(tmp_path, capsys):
    feed = Feed()
    assert feed.main(tmp_path) == 0
    first = capsys.readouterr().out
    later = NOW + timedelta(hours=30)
    assert feed.main(tmp_path, now=later) == 0
    second = capsys.readouterr().out
    assert [r.headers.get("if-none-match") is not None for r in feed.requests] == [False] * 3 + [
        True
    ] * 3
    assert "fetched_at=2026-12-14T18:00:00Z stale=no" in second  # revalidated, so fresh
    assert first.splitlines()[:-2] == second.splitlines()[:-2]


def test_changed_page_replaces_cached_page(tmp_path, capsys):
    Feed().main(tmp_path)
    changed = edited(P1, "CVE-2023-38802", baseScore=9.9)
    assert Feed(changed, P2, END).main(tmp_path) == 0
    assert "9.9" in capsys.readouterr().out
    assert b"9.9" in cache_file(tmp_path).read_bytes()


def test_unrequested_304_is_an_error():
    with pytest.raises(FeedError, match="^http-304$"):
        Feed(script=[httpx.Response(304)]).fetch()


@pytest.mark.parametrize(
    ("step", "kind"),
    [
        (lambda: reply(status=503), "http-503"),
        (lambda: reply(status=429), "http-429"),
        (lambda: httpx.ReadTimeout("secret text"), "timeout"),
        (lambda: httpx.ConnectError("secret text"), "connect"),
    ],
)
def test_retries_then_succeeds_or_gives_up(step, kind):
    feed = Feed(script=[step(), step()])
    assert len(feed.fetch()) == 3
    assert feed.sleeps == [1.0, 2.0]

    feed = Feed(script=[step(), step(), step()])
    with pytest.raises(FeedError, match=f"^{kind}$"):
        feed.fetch()
    assert (len(feed.requests), feed.sleeps) == (3, [1.0, 2.0])


@pytest.mark.parametrize("status", [301, 403, 404])
def test_other_statuses_do_not_retry(status):
    feed = Feed(script=[reply(status=status)])
    with pytest.raises(FeedError, match=f"^http-{status}$"):
        feed.fetch()
    assert (len(feed.requests), feed.sleeps) == (1, [])


@pytest.mark.parametrize(
    ("value", "wait"),
    [("30", 30), ("0", 1.0), ("Sun, 13 Dec 2026 12:00:09 GMT", 1.0)],
)
def test_retry_after(value, wait):
    feed = Feed(script=[reply(status=429, retry_after=value)])
    feed.fetch()
    assert feed.sleeps == [wait]


def test_retry_after_above_limit_gives_up():
    feed = Feed(script=[reply(status=429, retry_after="31")])
    with pytest.raises(FeedError, match="^http-429$"):
        feed.fetch()
    assert (len(feed.requests), feed.sleeps) == (1, [])


# --- malformed replies: the good cache survives ------------------------------------------------


@pytest.mark.parametrize(
    ("bad", "kind"),
    [
        (lambda: reply(b"<html></html>", ctype="text/html"), "content-type"),
        (lambda: reply(b"<html></html>"), "parse"),
        (lambda: reply(b'{"error": "x"}'), "parse"),
        (lambda: reply(b'["x"]'), "parse"),
        (lambda: reply(b'[{"title": "no ID"}]'), "parse"),
        (lambda: reply(b'[{"ID": "CVE-2024-0001", "baseScore": NaN}]'), "parse"),
        (lambda: reply(b'[{"ID": "CVE-2024-0001", "baseScore": 1e999}]'), "parse"),
        (lambda: reply(b"[" * 200_000), "parse"),
        (lambda: reply(b"[" + b" " * (5 * 1024 * 1024) + b"]"), "too-large"),
        (
            lambda: httpx.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                stream=httpx.ByteStream(b"not gzip"),
            ),
            "parse",
        ),
    ],
)
def test_malformed_reply_keeps_old_cache(tmp_path, capsys, caplog, bad, kind):
    assert Feed().main(tmp_path) == 0
    before = cache_file(tmp_path).read_bytes()
    feed = Feed(
        script=[
            httpx.Response(200, content=P1, headers={"content-type": "application/json"}),
            bad(),
        ]
    )
    assert feed.main(tmp_path) == 1  # page 1 is fine, page 2 is not
    assert len(feed.requests) == 2  # not retried
    assert cache_file(tmp_path).read_bytes() == before
    assert "stale=yes" in capsys.readouterr().out
    assert f"refresh failed ({kind})" in caplog.text


def test_malformed_reply_without_cache(tmp_path, capsys):
    assert Feed(script=[reply(b"{}")]).main(tmp_path) == 2
    assert capsys.readouterr().out == ""
    assert not cache_file(tmp_path).exists()


# --- cache and offline ---------------------------------------------------------------------------


def test_cache_file_layout_and_no_leftovers(tmp_path):
    Feed().main(tmp_path)
    data = json.loads(cache_file(tmp_path).read_text())
    assert (data["schema"], data["source"]) == (1, "https://security.paloaltonetworks.com/json")
    assert data["query"] == {"version": "PAN-OS 9.1"}
    assert data["fetched_at"] == "2026-12-13T12:00:00Z"
    assert [p["page"] for p in data["pages"]] == [1, 2, 3]
    assert data["pages"][0]["items"] == json.loads(P1)  # raw items, unchanged
    assert data["pages"][0]["etag"].startswith('W/"p1-')
    assert [f.name for f in cache_file(tmp_path).parent.iterdir()] == ["PAN-OS_9.1.json"]


def test_interrupted_write_keeps_old_file(tmp_path, monkeypatch):
    Feed().main(tmp_path)
    before = cache_file(tmp_path).read_bytes()

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(cache.os, "replace", fail)
    assert Feed().main(tmp_path, now=NOW + timedelta(hours=1)) == 1  # shown, but not stored
    assert cache_file(tmp_path).read_bytes() == before
    assert [f.name for f in cache_file(tmp_path).parent.iterdir()] == ["PAN-OS_9.1.json"]


@pytest.mark.parametrize(
    ("age", "stale", "code"),
    [
        (timedelta(hours=24), "no", 0),
        (timedelta(hours=24, seconds=1), "yes", 1),
        (timedelta(hours=-1), "yes", 1),  # dated in the future
    ],
)
def test_offline_uses_cache_only(tmp_path, capsys, age, stale, code):
    Feed().main(tmp_path)
    capsys.readouterr()
    feed = Feed()
    assert feed.main(tmp_path, "--offline", now=NOW + age) == code
    assert f"fetched_at=2026-12-13T12:00:00Z stale={stale}" in capsys.readouterr().out
    assert feed.requests == []


def test_offline_without_cache(tmp_path, caplog):
    feed = Feed()
    assert feed.main(tmp_path, "--offline") == 2
    assert feed.requests == []
    assert "no data (no-cache)" in caplog.text


def test_network_failure_uses_fresh_cache_as_stale(tmp_path, capsys, caplog):
    Feed().main(tmp_path)
    feed = Feed(script=[httpx.ConnectTimeout("secret text")] * 3)
    assert feed.main(tmp_path, now=NOW + timedelta(minutes=5)) == 1
    out = capsys.readouterr().out
    assert "stale=yes" in out
    assert "CVE-2023-38802" in out
    assert "refresh failed (timeout)" in caplog.text
    assert "secret text" not in caplog.text


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(schema=2),
        lambda d: d.update(source="https://example.test/json"),
        lambda d: d.update(query={"version": "PAN-OS 10.1"}),
        lambda d: d.update(fetched_at="yesterday"),
        lambda d: d.update(pages=[]),
        lambda d: d["pages"].pop(),  # no empty last page: an incomplete run
        lambda d: d["pages"].pop(0),
        lambda d: d["pages"][0].update(items=["x"]),
        lambda d: d["pages"][0].update(items=[{"title": "no ID"}]),
        lambda d: d["pages"][0].update(etag=5),
    ],
)
def test_bad_cache_is_ignored_then_replaced(tmp_path, change):
    Feed().main(tmp_path)
    path = cache_file(tmp_path)
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))
    assert Feed().main(tmp_path, "--offline") == 2
    feed = Feed()
    assert feed.main(tmp_path) == 0
    assert all("if-none-match" not in r.headers for r in feed.requests)
    assert Feed().main(tmp_path, "--offline") == 0


def test_truncated_cache_file(tmp_path):
    Feed().main(tmp_path)
    path = cache_file(tmp_path)
    path.write_bytes(path.read_bytes()[:500])
    assert Feed().main(tmp_path, "--offline") == 2


def test_unsafe_etag_is_never_sent(tmp_path):
    Feed().main(tmp_path)
    path = cache_file(tmp_path)
    data = json.loads(path.read_text())
    data["pages"][0]["etag"] = '"x"\r\nX-Evil: 1'
    path.write_text(json.dumps(data))
    feed = Feed()
    assert feed.main(tmp_path) == 0
    assert "if-none-match" not in feed.requests[0].headers


# --- output and exit codes ------------------------------------------------------------------


def test_output_for_fw1(tmp_path, capsys):
    assert Feed().main(tmp_path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[:4] for line in lines[1:6]] == [
        ["CVE-2023-38802", "HIGH", "8.2", "affected"],
        ["CVE-2024-0007", "MEDIUM", "6.3", "other-platform"],
        ["CVE-2023-48795", "MEDIUM", "6.0", "affected"],
        ["CVE-2020-1968", "LOW", "3.7", "affected"],
        ["CVE-2020-2035", "LOW", "3.0", "affected"],
    ]
    assert lines[6:] == [
        "",
        "fetched_at=2026-12-13T12:00:00Z stale=no",
        "advisories=12 applies=4 other-platform=1 unknown=0",
    ]


def test_equal_scores_sort_by_id(tmp_path, capsys):
    p2 = edited(P2, "CVE-2020-2035", baseScore=3.7)
    p2 = edited(p2, "CVE-2020-1968", baseScore=3.7)
    Feed(P1, p2, END).main(tmp_path)
    out = capsys.readouterr().out
    assert out.index("CVE-2020-1968") < out.index("CVE-2020-2035")


@pytest.mark.parametrize(
    ("changes", "note"),
    [
        ({"version": ["PAN-OS 9.1"], "affected": ["<= 9.1.5"], "fixed": ["> 9.1.5"]}, "unparsed"),
        ({"version": ["PAN-OS 9.1"], "affected": [""], "fixed": [""]}, "nodata"),
        ({"version": ["PAN-OS 9.1.x"], "affected": ["All"], "fixed": [""]}, "no-row"),
        ({"version": None, "affected": None, "fixed": None}, "no-row"),
        ({"affected": ["All"]}, "malformed"),  # lists of different lengths
        ({"version": "PAN-OS 9.1"}, "malformed"),
        ({"ID": "NEW-2026-1"}, "malformed"),
    ],
)
def test_unreadable_advisory_is_unknown(tmp_path, capsys, changes, note):
    """CVE-2024-3384 does not affect 9.1.15-h1; once unreadable it must show as unknown."""
    assert Feed(edited(P1, "CVE-2024-3384", **changes), P2, END).main(tmp_path) == 1
    out = capsys.readouterr().out
    line = next(x for x in out.splitlines() if changes.get("ID", "CVE-2024-3384") in x)
    assert " unknown " in line
    assert line.endswith(note)
    assert "unknown=1" in out


def test_huge_integer_score(tmp_path, capsys):
    assert Feed(edited(P1, "CVE-2023-38802", baseScore=10**400), P2, END).main(tmp_path) == 0
    assert "CVE-2023-38802" in capsys.readouterr().out  # listed, without a score


def test_feed_text_is_cleaned(tmp_path, capsys):
    evil = "All \x1b[2J‮\ud800\nFAKE " + "x" * 500
    changes = {"version": ["PAN-OS 9.1"], "affected": [evil], "fixed": ["None"]}
    Feed(edited(P1, "CVE-2023-38802", baseSeverity="HI\x07GH", **changes), P2, END).main(tmp_path)
    out = capsys.readouterr().out
    assert all(c == "\n" or c.isprintable() for c in out)
    assert "\nFAKE" not in out
    assert max(len(line) for line in out.splitlines()) < 200
    assert "HIGH" in out


def test_platform_case_does_not_hide_a_match(tmp_path, capsys):
    changes = {"version": ["PAN-OS 9.1"], "affected": ["All on PA-220"], "fixed": ["None"]}
    body = edited(P1, "CVE-2024-3384", **changes)
    Feed(body, P2, END).main(tmp_path, "--platform", "pa-220")
    assert "applies=5 other-platform=1" in capsys.readouterr().out


def test_user_agent_override(tmp_path):
    feed = Feed()
    feed.main(tmp_path, "--user-agent", "other/2.0")
    assert {r.headers["user-agent"] for r in feed.requests} == {"other/2.0"}


@pytest.mark.parametrize(
    "args",
    [
        ["--version", "9.1"],
        ["--version", "../9.1.1"],
        ["--version", "9.1.15", "--user-agent", "x\r\nX-Evil: 1"],
        ["--version", "9.1.15", "--platform", " "],
        [],
    ],
)
def test_bad_arguments(args, capsys):
    with pytest.raises(SystemExit) as exc:
        main(args, transport=Feed().transport)
    assert exc.value.code == 2


def test_default_cache_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    feed = Feed()
    assert main(ARGS, transport=feed.transport, now=lambda: NOW) == 0
    assert (tmp_path / ".cache/watchstander/know/panos_adv/PAN-OS_9.1.json").exists()
    assert panos_adv.USER_AGENT == "know-feed-client/1.0"

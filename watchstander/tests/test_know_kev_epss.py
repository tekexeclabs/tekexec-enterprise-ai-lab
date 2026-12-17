"""KNOW-05: KEV and EPSS feeds and the cache additions. Recorded replies only, no network."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from console.know import cache
from console.know.feeds import epss, kev
from console.know.feeds._http import FeedError
from tests.know_net import (
    EPSS_HOST,
    EPSS_ROWS,
    KEV,
    KEV_HOST,
    LAST_MODIFIED,
    NOW,
    Net,
    epss_body,
    json_reply,
    kev_body,
)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


def catalog_of(body: bytes) -> kev.Catalog:
    rows, meta = kev.parse_reply(body)
    return kev.read(cache.Cached(kev.SOURCE, {}, NOW, (cache.Page(None, rows),), meta))


def set_row(cve: str, **changes):
    def change(data):
        next(r for r in data["vulnerabilities"] if r["cveID"] == cve).update(changes)

    return change


# --- KEV: parsing ------------------------------------------------------------------------------


def test_kev_fixture_parses():
    cat = catalog_of(KEV)
    assert (cat.version, cat.released, cat.rows, cat.malformed) == (
        "2026.12.16",
        "2026-12-16T20:17:57.528Z",
        5,
        0,
    )
    assert kev.lookup(cat, "CVE-2024-3400") == kev.Entry("yes", "2024-04-12", "2024-04-19", "Known")
    assert kev.lookup(cat, "CVE-2022-32793").ransomware == "Unknown"
    assert kev.lookup(cat, "CVE-2023-48795") == kev.Entry("no")
    assert kev.lookup(None, "CVE-2024-3400") == kev.Entry("unknown", note="kev-no-data")


def test_kev_other_ransomware_value_is_question_mark():
    cat = catalog_of(kev_body(set_row("CVE-2024-3400", knownRansomwareCampaignUse="Likely")))
    assert kev.lookup(cat, "CVE-2024-3400").ransomware == "?"


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (b"{not json", "parse"),
        (b"[]", "parse"),
        (kev_body(lambda d: d.pop("catalogVersion")), "parse"),
        (kev_body(lambda d: d.pop("dateReleased")), "parse"),
        (kev_body(lambda d: d.pop("count")), "parse"),
        (kev_body(lambda d: d.pop("vulnerabilities")), "parse"),
        (kev_body(lambda d: d.update(count="5")), "parse"),
        (kev_body(lambda d: d.update(count=True)), "parse"),
        (kev_body(lambda d: d.update(dateReleased="yesterday")), "parse"),
        (kev_body(lambda d: d.update(catalogVersion="a b\n")), "parse"),
        (kev_body(lambda d: d["vulnerabilities"].append("CVE-2024-0001")), "parse"),
        (kev_body(lambda d: d.update(count=1850)), "truncated"),
        (kev_body(lambda d: d["vulnerabilities"].pop()), "truncated"),
        (kev_body(lambda d: d.update(count=0, vulnerabilities=[])), "empty"),
        (KEV.replace(b'"count": 5', b'"count": NaN'), "parse"),
    ],
)
def test_kev_bad_reply(body, kind):
    with pytest.raises(FeedError, match=f"^{kind}$"):
        kev.parse_reply(body)


def test_kev_cveid_is_stripped_and_upper_cased():
    cat = catalog_of(kev_body(set_row("CVE-2024-3400", cveID="  cve-2024-3400\t")))
    assert kev.lookup(cat, "CVE-2024-3400").status == "yes"
    assert cat.malformed == 0


@pytest.mark.parametrize(
    "changes",
    [
        {"cveID": "CVE-2024-3400 and CVE-2020-2021"},
        {"cveID": "CVE-2024-3400x"},
        {"cveID": "CVE 2024-3400; see CVE-2024-3400"},
        {"dateAdded": "2024-13-45"},
        {"dueDate": None},
    ],
)
def test_kev_malformed_row_makes_its_cve_unknown(changes):
    cat = catalog_of(kev_body(set_row("CVE-2024-3400", **changes)))
    assert cat.malformed == 1
    assert kev.lookup(cat, "CVE-2024-3400") == kev.Entry("unknown", note="kev-malformed-row")
    assert kev.lookup(cat, "CVE-2023-48795").status == "no"  # unrelated CVEs are not affected
    assert kev.lookup(cat, "CVE-2020-2021").status == "yes"  # a good row still wins


def test_kev_malformed_row_without_cveid_searches_the_row():
    """No usable cveID: a CVE named anywhere in the row (here, in notes) becomes unknown."""
    notes = "https://security.paloaltonetworks.com/CVE-2024-3400"
    cat = catalog_of(kev_body(set_row("CVE-2024-3400", cveID=None, notes=notes)))
    assert kev.lookup(cat, "CVE-2024-3400").status == "unknown"
    cat = catalog_of(kev_body(set_row("CVE-2024-3400", cveID=" ", notes=notes)))
    assert kev.lookup(cat, "CVE-2024-3400").status == "unknown"


def test_kev_malformed_row_does_not_match_a_longer_cve():
    cat = catalog_of(kev_body(set_row("CVE-2024-3400", cveID="CVE-2024-34000-x")))
    assert kev.lookup(cat, "CVE-2024-3400").status == "no"
    assert kev.lookup(cat, "CVE-2024-34000").status == "unknown"


# --- KEV: fetch, 304, cache --------------------------------------------------------------------


def get(tmp_path, net, now=NOW, **kw):
    return kev.get_catalog(
        tmp_path, transport=net.transport, sleep=net.sleeps.append, now=now, **kw
    )


def test_kev_first_fetch_and_cache_file(tmp_path):
    net = Net()
    result = get(tmp_path, net)
    assert (result.status, result.stale, result.stored) == ("updated", False, True)
    (req,) = net.requests
    assert str(req.url) == kev.SOURCE
    assert req.headers["user-agent"] == "know-feed-client/1.0"
    assert "if-modified-since" not in req.headers and "if-none-match" not in req.headers
    data = json.loads(kev.cache_path(tmp_path).read_text())
    assert data["meta"] == {
        "catalogVersion": "2026.12.16",
        "dateReleased": "2026-12-16T20:17:57.528Z",
        "count": "5",
    }
    assert data["pages"][0]["last_modified"] == LAST_MODIFIED
    assert data["pages"][0]["items"] == json.loads(KEV)["vulnerabilities"]


def test_kev_304_sends_both_validators_and_keeps_rows(tmp_path):
    net = Net()
    get(tmp_path, net)
    later = datetime(2026, 12, 17, 23, 0, 0, tzinfo=UTC)
    result = get(tmp_path, net, now=later)
    req = net.requests[1]
    assert req.headers["if-modified-since"] == LAST_MODIFIED
    assert req.headers["if-none-match"] == '"1e3890-662c5f8802920"'
    assert (result.status, result.stale) == ("not-modified", False)
    assert result.data.fetched_at == later
    assert kev.read(result.data).rows == 5
    assert kev.read(kev.get_catalog(tmp_path, offline=True, now=later).data).rows == 5


def test_kev_unrequested_304_is_an_error(tmp_path):
    net = Net(script={KEV_HOST: [httpx.Response(304)]})
    with pytest.raises(FeedError, match="^http-304$"):
        get(tmp_path, net)


def test_kev_unsafe_last_modified_is_never_sent(tmp_path):
    get(tmp_path, Net())
    path = kev.cache_path(tmp_path)
    data = json.loads(path.read_text())
    data["pages"][0]["last_modified"] = LAST_MODIFIED + "\r\nX-Evil: 1"
    data["pages"][0]["etag"] = None
    path.write_text(json.dumps(data))
    net = Net()
    assert get(tmp_path, net).status == "updated"
    assert "if-modified-since" not in net.requests[0].headers


def test_kev_too_large(tmp_path):
    big = json_reply(b"[" + b" " * (10 * 1024 * 1024) + b"]")
    with pytest.raises(FeedError, match="^too-large$"):
        get(tmp_path, Net(script={KEV_HOST: [big]}))


def test_kev_failed_refresh_keeps_cache(tmp_path):
    get(tmp_path, Net())
    before = kev.cache_path(tmp_path).read_bytes()
    net = Net(script={KEV_HOST: [json_reply(kev_body(lambda d: d.update(count=9)))]})
    result = get(tmp_path, net)
    assert (result.status, result.error, result.stale) == ("cached", "truncated", True)
    assert kev.cache_path(tmp_path).read_bytes() == before


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.pop("meta"),
        lambda d: d["meta"].update(count="4"),
        lambda d: d["meta"].update(catalogVersion=5),
        lambda d: d["pages"].append(dict(d["pages"][0], page=2)),
    ],
)
def test_kev_bad_cache_is_ignored(tmp_path, change):
    get(tmp_path, Net())
    path = kev.cache_path(tmp_path)
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))
    with pytest.raises(FeedError, match="^no-cache$"):
        kev.get_catalog(tmp_path, offline=True, now=NOW)


# --- EPSS: batches and parsing ------------------------------------------------------------------


def test_batches_by_count():
    cves = [f"CVE-2024-{n:05d}" for n in range(250)]
    parts = epss.batches(cves)
    assert [len(p) for p in parts] == [100, 100, 50]
    assert [c for p in parts for c in p] == cves


def test_batches_by_url_length():
    cves = [f"CVE-2024-{n:012d}" for n in range(250)]
    parts = epss.batches(cves)
    assert all(len(epss._url(p)) <= epss.MAX_URL for p in parts)
    assert all(len(p) < 100 for p in parts)
    assert [c for p in parts for c in p] == cves


def scores_for(net, cves, tmp_path):
    result = epss.get_scores(
        tmp_path, cves, transport=net.transport, sleep=net.sleeps.append, now=NOW
    )
    return result, epss.read(result.data) if result.data else None


def test_epss_values_and_missing_cve_is_unknown(tmp_path):
    net = Net()
    result, scores = scores_for(net, ["CVE-2023-48795", "CVE-2099-99999"], tmp_path)
    (req,) = net.requests
    assert str(req.url) == f"{epss.SOURCE}?cve=CVE-2023-48795,CVE-2099-99999&limit=2"
    assert epss.lookup(scores, "CVE-2023-48795").score == epss.Score(
        "CVE-2023-48795", 0.94451, 0.99854, "2026-12-16"
    )
    assert epss.lookup(scores, "CVE-2099-99999") == epss.Lookup(None, "not-in-epss")
    assert epss.lookup(scores, "CVE-2024-3400") == epss.Lookup(None, "not-looked-up")
    assert epss.lookup(None, "CVE-2023-48795") == epss.Lookup(None, "not-looked-up")


def test_epss_limit_always_set_and_batches_sent(tmp_path):
    cves = sorted({r["cve"] for r in EPSS_ROWS} | {f"CVE-2025-{n:05d}" for n in range(150)})
    net = Net()
    result, scores = scores_for(net, cves, tmp_path)
    assert [int(r.url.params["limit"]) for r in net.requests] == [100, 64]
    assert sum(s is not None for s in (epss.lookup(scores, c).score for c in cves)) == 14
    assert len(result.data.pages) == 2


def row(cve="CVE-2023-48795", **changes):
    base = next(r for r in EPSS_ROWS if r["cve"] == "CVE-2023-48795")
    return {**base, "cve": cve, **changes}


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (b"not json", "parse"),
        (epss_body([row()], status="error"), "parse"),
        (epss_body([row()], total="1"), "parse"),
        (epss_body([row()], total=2), "truncated"),
        (epss_body([row()], total=0), "parse"),
        (epss_body([row(), row()]), "parse"),  # duplicate
        (epss_body([row("CVE-2024-3400")]), "parse"),  # not requested
        (epss_body([row(epss="1.5")]), "parse"),
        (epss_body([row(epss="-0.1")]), "parse"),
        (epss_body([row(epss="NaN")]), "parse"),
        (epss_body([row(epss="1e-3")]), "parse"),
        (epss_body([row(epss=0.5)]), "parse"),  # a number, not a string
        (epss_body([row(percentile=None)]), "parse"),
        (epss_body([row(date="2026-13-45")]), "parse"),
        (epss_body([row(cve="cve-2023-48795")]), "parse"),
        (epss_body([row()]).replace(b'"offset": 0', b'"offset": NaN'), "parse"),
    ],
)
def test_epss_bad_reply_fails_the_batch(tmp_path, body, kind):
    net = Net(script={EPSS_HOST: [json_reply(body)]})
    result, scores = scores_for(net, ["CVE-2023-48795"], tmp_path)
    assert (result.data, result.error, result.status) == (None, kind, "no-data")
    assert not epss.cache_path(tmp_path).exists()


def test_epss_retries_then_fails(tmp_path):
    net = Net(script={EPSS_HOST: [json_reply(b"{}", status=503)] * 3})
    result, _ = scores_for(net, ["CVE-2023-48795"], tmp_path)
    assert (result.error, net.sleeps) == ("http-503", [1.0, 2.0])


def test_epss_partial_batch_failure_keeps_cache_byte_for_byte(tmp_path, caplog):
    cves = sorted({r["cve"] for r in EPSS_ROWS} | {f"CVE-2025-{n:05d}" for n in range(150)})
    scores_for(Net(), cves, tmp_path)
    before = epss.cache_path(tmp_path).read_bytes()
    good = Net().handler  # batch 1 is answered properly, batch 2 times out
    net = Net(script={EPSS_HOST: [None, *[httpx.ReadTimeout("secret text")] * 3]})

    def handler(request):
        if request.url.host == EPSS_HOST and net.script[EPSS_HOST][:1] == [None]:
            net.script[EPSS_HOST].pop(0)
            return good(request)
        return net.handler(request)

    result = epss.get_scores(
        tmp_path, cves, transport=httpx.MockTransport(handler), sleep=lambda s: None, now=NOW
    )
    assert (result.status, result.error, result.stale) == ("cached", "timeout", True)
    assert epss.cache_path(tmp_path).read_bytes() == before
    assert "batch 2 of 2 failed (timeout)" in caplog.text
    assert "secret text" not in caplog.text


def test_epss_malformed_cached_row_is_unknown(tmp_path):
    scores_for(Net(), ["CVE-2023-48795", "CVE-2024-3400"], tmp_path)
    path = epss.cache_path(tmp_path)
    data = json.loads(path.read_text())
    for item in data["pages"][0]["items"]:
        if item["cve"] == "CVE-2024-3400":
            item["epss"] = "high"
    path.write_text(json.dumps(data))
    scores = epss.read(cache.load(path, epss.SOURCE, {}))
    assert epss.lookup(scores, "CVE-2024-3400") == epss.Lookup(None, "malformed")
    assert epss.lookup(scores, "CVE-2023-48795").score is not None


# --- cache backward compatibility ----------------------------------------------------------------


def test_knows02_cache_file_still_loads(tmp_path):
    """A file in the KNOW-02 layout (no meta, no last_modified) loads with empty defaults."""
    path = tmp_path / "old.json"
    old = {
        "schema": 1,
        "source": "s",
        "query": {"version": "PAN-OS 9.1"},
        "fetched_at": "2026-12-13T12:00:00Z",
        "pages": [{"page": 1, "etag": 'W/"x"', "items": [{"ID": "CVE-2024-0001"}]}],
    }
    path.write_text(json.dumps(old))
    data = cache.load(path, "s", {"version": "PAN-OS 9.1"})
    assert data.meta == {}
    assert data.pages[0] == cache.Page('W/"x"', [{"ID": "CVE-2024-0001"}], None)
    cache.save(path, data)
    assert json.loads(path.read_text()) == old  # nothing new is written for KNOW-02 data


def test_cache_round_trip_with_new_fields(tmp_path):
    path = tmp_path / "new.json"
    page = cache.Page(None, [{"a": 1}], LAST_MODIFIED)
    cache.save(path, cache.Cached("s", {}, NOW, (page,), {"k": "v"}))
    data = cache.load(path, "s", {})
    assert (data.meta, data.pages[0].last_modified) == ({"k": "v"}, LAST_MODIFIED)
    assert json.loads(path.read_text())["schema"] == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(meta={"k": 1}),
        lambda d: d.update(meta=["k"]),
        lambda d: d["pages"][0].update(last_modified=5),
    ],
)
def test_cache_bad_new_fields(tmp_path, change):
    path = tmp_path / "new.json"
    cache.save(path, cache.Cached("s", {}, NOW, (cache.Page(None, []),), {"k": "v"}))
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))
    with pytest.raises(cache.CacheError):
        cache.load(path, "s", {})

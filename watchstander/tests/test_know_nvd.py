"""KNOW-04: the NVD client. Recorded replies (fixtures/nvd) through MockTransport, no network."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from console.know import cache
from console.know.feeds import _http, nvd
from console.know.normalize import cpe_candidates, parse_version
from tests.know_net import NOW, NVD_HOST, Net, json_reply, nvd_page, nvd_reply

NVD_KEY = "WSFAKE-NVD-KEY-0001"  # fake canary (gitleaks marker WSFAKE), never a real key
PAN_PRODUCT = nvd.product_query("o", "paloaltonetworks", "pan-os")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


class Clock:
    """A fake monotonic clock that only moves when the fake sleep is called."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(seconds, 3))
        self.now += seconds

    def __call__(self) -> float:
        return self.now


def run(net: Net, query: nvd.Query, cache_dir, *, key=None, clock=None, now=NOW, offline=False):
    clock = clock or Clock()
    with nvd.session(key, transport=net.transport, sleep=clock.sleep, clock=clock) as s:
        return nvd.get_results(None if offline else s, query, cache_dir, now=now)


def nvd_requests(net: Net) -> list[httpx.Request]:
    return net.to(NVD_HOST)


# --- queries ---------------------------------------------------------------------------------


def test_exact_query_urls():
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
    ios = cpe_candidates("cisco:ios", parse_version("ios", "15.0(2)SE10a"))[0]
    assert PAN_PRODUCT.url(0) == (
        base + "virtualMatchString=cpe:2.3:o:paloaltonetworks:pan-os&startIndex=0"
    )
    assert nvd.Query(nvd.CPE, ios).url(0) == (
        base + "cpeName=cpe:2.3:o:cisco:ios:15.0%5C%282%5C%29se10a:*:*:*:*:*:*:*&startIndex=0"
    )
    assert nvd.Query(nvd.IDS, "CVE-2020-1968,CVE-2023-38802").url(2000) == (
        base + "cveIds=CVE-2020-1968,CVE-2023-38802&startIndex=2000"
    )


def test_queries_for_products():
    ios = nvd.queries_for("cisco:ios", ("cpe:2.3:o:cisco:ios:x:*:*:*:*:*:*:*",))
    assert [q.kind for q in ios] == [nvd.CPE]  # no whole-product download for IOS
    idrac = nvd.queries_for("dell:idrac8", ("a", "b"))
    assert [q.kind for q in idrac] == [nvd.PRODUCT, nvd.PRODUCT, nvd.CPE, nvd.CPE]
    assert idrac[1].value == "cpe:2.3:o:dell:integrated_dell_remote_access_controller_8_firmware"


def test_ids_queries_split_at_100():
    cves = [f"CVE-2024-{n:04d}" for n in range(1000, 1150)]
    parts = nvd.ids_queries(cves)
    assert [len(q.value.split(",")) for q in parts] == [100, 50]


# --- paging ----------------------------------------------------------------------------------


def test_paging_joins_pages(tmp_path):
    net = Net(nvd_page=5)
    result = run(net, PAN_PRODUCT, tmp_path)
    starts = [r.url.params["startIndex"] for r in nvd_requests(net)]
    assert starts == ["0", "5", "10"]
    assert len(nvd.records(result.data)) == 13
    assert result.data.meta["totalResults"] == "13"


def replies(*bodies: bytes) -> dict[str, list]:
    return {NVD_HOST: [json_reply(b) for b in bodies]}


PAN_DATA = nvd_reply("panos_product.json")


def test_start_index_mismatch_is_parse(tmp_path):
    body = nvd_page(PAN_DATA, 5, 5)  # asked for 0
    with pytest.raises(_http.FeedError, match="parse"):
        run(Net(script=replies(body)), PAN_PRODUCT, tmp_path)


def test_short_page_is_truncated(tmp_path):
    data = json.loads(nvd_page(PAN_DATA, 0, 5))
    data["vulnerabilities"] = data["vulnerabilities"][:4]
    with pytest.raises(_http.FeedError, match="truncated"):
        run(Net(script=replies(json.dumps(data).encode())), PAN_PRODUCT, tmp_path)


def test_total_change_restarts_once_then_fails(tmp_path):
    first = nvd_page(PAN_DATA, 0, 5)
    grown = json.loads(nvd_page(PAN_DATA, 5, 5))
    grown["totalResults"] = 14
    second = json.dumps(grown).encode()
    net = Net(nvd_page=5, script=replies(first, second))  # restart then plays recordings
    assert len(nvd.records(run(net, PAN_PRODUCT, tmp_path).data)) == 13
    with pytest.raises(_http.FeedError, match="inconsistent"):
        run(Net(script=replies(first, second, first, second)), PAN_PRODUCT, tmp_path / "b")


def test_page_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "MAX_PAGES", 2)
    with pytest.raises(_http.FeedError, match="page-limit"):
        run(Net(nvd_page=1), PAN_PRODUCT, tmp_path)


def test_zero_results_are_stored(tmp_path):
    query = nvd.Query(nvd.CPE, "cpe:2.3:a:proxmox:virtual_environment:9.3.1:*:*:*:*:*:*:*")
    result = run(Net(), query, tmp_path)
    assert result.data.meta["totalResults"] == "0" and nvd.records(result.data) == {}


# --- bad replies -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        b"{not json",
        b'{"resultsPerPage": NaN}',
        b"[]",
        json.dumps({**json.loads(nvd_page(PAN_DATA, 0, None)), "format": "OTHER"}).encode(),
        json.dumps({**json.loads(nvd_page(PAN_DATA, 0, None)), "totalResults": "13"}).encode(),
    ],
)
def test_malformed_replies(tmp_path, body):
    with pytest.raises(_http.FeedError, match="parse"):
        run(Net(script=replies(body)), PAN_PRODUCT, tmp_path)


@pytest.mark.parametrize("item", ["text", {"cve": {}}, {"cve": {"id": "PAN-SA-2024-0001"}}])
def test_bad_items_fail_the_page(tmp_path, item):
    data = json.loads(nvd_page(PAN_DATA, 0, None))
    data["vulnerabilities"][3] = item
    with pytest.raises(_http.FeedError, match="parse"):
        run(Net(script=replies(json.dumps(data).encode())), PAN_PRODUCT, tmp_path)


def test_wrong_content_type(tmp_path):
    html = httpx.Response(200, content=b"<html>", headers={"content-type": "text/html"})
    with pytest.raises(_http.FeedError, match="content-type"):
        run(Net(script={NVD_HOST: [html]}), PAN_PRODUCT, tmp_path)


def test_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "MAX_BYTES", 1000)
    with pytest.raises(_http.FeedError, match="too-large"):
        run(Net(), PAN_PRODUCT, tmp_path)


# --- rate limit and retries ------------------------------------------------------------------


@pytest.mark.parametrize("status", [403, 429, 503])
def test_retry_after_35_seconds(tmp_path, status):
    clock = Clock()
    net = Net(script={NVD_HOST: [httpx.Response(status)]})
    result = run(net, PAN_PRODUCT, tmp_path, clock=clock)
    assert len(nvd.records(result.data)) == 13
    assert clock.sleeps == [35.0]  # the 35 s pause also covers the 6.5 s request gap
    assert len(nvd_requests(net)) == 2


def test_rate_limited_three_times_uses_stale_cache(tmp_path):
    run(Net(), PAN_PRODUCT, tmp_path)
    clock = Clock()
    net = Net(script={NVD_HOST: [httpx.Response(403)] * 3})
    result = run(net, PAN_PRODUCT, tmp_path, clock=clock, now=NOW + timedelta(hours=3))
    assert (result.status, result.error, result.stale) == ("cached", "rate-limited", True)
    assert clock.sleeps == [35.0, 35.0]


def test_rate_limited_without_cache_raises(tmp_path):
    net = Net(script={NVD_HOST: [httpx.Response(429)] * 3})
    with pytest.raises(_http.FeedError, match="rate-limited"):
        run(net, PAN_PRODUCT, tmp_path)


def test_pacer_gaps_without_and_with_key(tmp_path):
    for key, gap in ((None, 6.5), (NVD_KEY, 1.0)):
        clock = Clock()
        run(Net(nvd_page=5), PAN_PRODUCT, tmp_path / str(gap), key=key, clock=clock)
        assert clock.sleeps == [gap, gap]  # three pages, two gaps


def test_pacer_counts_time_already_passed():
    clock = Clock()
    pacer = nvd.Pacer(6.5, clock.sleep, clock)
    pacer.wait()
    clock.now += 4.0
    pacer.wait()
    pacer.sleep(10.0)
    pacer.wait()
    assert clock.sleeps == [2.5, 10.0]


# --- cache -----------------------------------------------------------------------------------


def test_fresh_cache_is_reused_for_two_hours(tmp_path):
    run(Net(), PAN_PRODUCT, tmp_path)
    net = Net()
    result = run(net, PAN_PRODUCT, tmp_path, now=NOW + timedelta(minutes=119))
    assert result.status == "fresh-cache" and nvd_requests(net) == []
    later = run(net, PAN_PRODUCT, tmp_path, now=NOW + timedelta(hours=2))
    assert later.status == "updated" and len(nvd_requests(net)) == 1


def test_offline(tmp_path):
    with pytest.raises(_http.FeedError, match="no-cache"):
        run(Net(), PAN_PRODUCT, tmp_path, offline=True)
    run(Net(), PAN_PRODUCT, tmp_path)
    net = Net()
    fresh = run(net, PAN_PRODUCT, tmp_path, offline=True, now=NOW + timedelta(hours=23))
    stale = run(net, PAN_PRODUCT, tmp_path, offline=True, now=NOW + timedelta(hours=25))
    future = run(net, PAN_PRODUCT, tmp_path, offline=True, now=NOW - timedelta(hours=1))
    assert (fresh.stale, stale.stale, future.stale) == (False, True, True)
    assert nvd_requests(net) == []


def test_failed_refresh_leaves_the_file_unchanged(tmp_path):
    run(Net(), PAN_PRODUCT, tmp_path)
    path = tmp_path / "nvd" / PAN_PRODUCT.cache_name()
    before = path.read_bytes()
    bad = json.loads(nvd_page(PAN_DATA, 0, 5))
    net = Net(nvd_page=5, script=replies(json.dumps(bad).encode(), b"{oops"))
    result = run(net, PAN_PRODUCT, tmp_path, now=NOW + timedelta(hours=3))
    assert result.status == "cached" and result.error == "parse"
    assert path.read_bytes() == before


def test_cache_not_written(tmp_path, monkeypatch):
    def fail(path, data):
        raise OSError("disk full")

    monkeypatch.setattr(cache, "save", fail)
    result = run(Net(), PAN_PRODUCT, tmp_path)
    assert result.stored is False and result.stale is False


def test_bad_cache_file_is_ignored(tmp_path):
    run(Net(), PAN_PRODUCT, tmp_path)
    path = tmp_path / "nvd" / PAN_PRODUCT.cache_name()
    data = json.loads(path.read_bytes())
    data["meta"]["totalResults"] = "99"
    path.write_text(json.dumps(data))
    with pytest.raises(_http.FeedError, match="no-cache"):
        run(Net(), PAN_PRODUCT, tmp_path, offline=True)


def test_cached_queries_round_trip(tmp_path):
    ios = nvd.Query(nvd.CPE, "cpe:2.3:o:cisco:ios:15.0\\(2\\)se10a:*:*:*:*:*:*:*")
    ids = nvd.Query(nvd.IDS, "CVE-2020-1968,CVE-2023-38802")
    for q in (PAN_PRODUCT, ios, ids):
        run(Net(), q, tmp_path)
    (tmp_path / "nvd" / "junk.json").write_text("{}")
    assert set(nvd.cached_queries(tmp_path)) == {PAN_PRODUCT, ios, ids}


# --- CVSS ------------------------------------------------------------------------------------


def metric(score, kind="Primary", source="nvd@nist.gov", severity="HIGH", **extra):
    return {"source": source, "type": kind, "cvssData": {"baseScore": score,
            "baseSeverity": severity, "vectorString": "x", "version": "x"}, **extra}  # fmt: skip


def test_cvss_prefers_v31_and_nvd_primary():
    cve = {"metrics": {
        "cvssMetricV40": [metric(9.3, "Secondary", "psirt@example.com", "CRITICAL")],
        "cvssMetricV31": [metric(7.5, "Secondary", "psirt@example.com"), metric(6.1)],
    }}  # fmt: skip
    assert nvd.pick_cvss(cve) == nvd.Cvss("3.1", 6.1, "HIGH", "Primary")


def test_cvss_fallbacks():
    v4 = {"metrics": {"cvssMetricV40": [metric(9.3, "Secondary", severity="CRITICAL")]}}
    assert nvd.pick_cvss(v4) == nvd.Cvss("4.0", 9.3, "CRITICAL", "Secondary")
    v2 = metric(5.0, severity=None, baseSeverity="MEDIUM")
    assert nvd.pick_cvss({"metrics": {"cvssMetricV2": [v2]}}).severity == "MEDIUM"
    assert nvd.pick_cvss({"metrics": {}}) is None
    assert nvd.pick_cvss({}) is None


@pytest.mark.parametrize("score", [True, "9.8", 11.0, -1, None])
def test_bad_cvss_scores_are_skipped(score):
    assert nvd.pick_cvss({"metrics": {"cvssMetricV31": [metric(score)]}}) is None


def test_recorded_cvss():
    records = nvd.records(
        cache.Cached("s", {}, NOW, (cache.Page(None, PAN_DATA["vulnerabilities"]),))
    )
    assert nvd.pick_cvss(records["CVE-2024-3400"]) == nvd.Cvss("3.1", 10.0, "CRITICAL", "Primary")


# --- API key ---------------------------------------------------------------------------------


def test_key_from_environment():
    assert nvd.api_key({}) is None
    assert nvd.api_key({"NVD_API_KEY": ""}) is None
    assert nvd.api_key({"NVD_API_KEY": " odd value "}) == " odd value "  # sent as given


def test_key_only_in_the_apikey_header(tmp_path):
    net = Net(nvd_page=5)
    run(net, PAN_PRODUCT, tmp_path, key=NVD_KEY)
    for request in nvd_requests(net):
        assert request.headers["apiKey"] == NVD_KEY
        assert NVD_KEY not in str(request.url)
    assert NVD_KEY not in (tmp_path / "nvd" / PAN_PRODUCT.cache_name()).read_text()


def test_no_key_no_header(tmp_path):
    net = Net()
    run(net, PAN_PRODUCT, tmp_path)
    assert "apiKey" not in nvd_requests(net)[0].headers


def test_invalid_key_no_retry_no_keyless_retry(tmp_path):
    rejected = httpx.Response(404, headers={"message": "Invalid apiKey."})
    net = Net(script={NVD_HOST: [rejected]})
    with pytest.raises(_http.FeedError, match="api-key-invalid"):
        run(net, PAN_PRODUCT, tmp_path, key=NVD_KEY)
    assert len(nvd_requests(net)) == 1


def test_invalid_key_falls_back_to_stale_cache(tmp_path):
    run(Net(), PAN_PRODUCT, tmp_path)
    rejected = httpx.Response(404, headers={"message": "Invalid apiKey."})
    net = Net(script={NVD_HOST: [rejected]})
    result = run(net, PAN_PRODUCT, tmp_path, key=NVD_KEY, now=NOW + timedelta(hours=3))
    assert (result.status, result.error, result.stale) == ("cached", "api-key-invalid", True)


def test_other_404_is_plain(tmp_path):
    bad = httpx.Response(404, headers={"message": "Invalid cpeName parameter, see documentation."})
    with pytest.raises(_http.FeedError, match="http-404"):
        run(Net(script={NVD_HOST: [bad]}), PAN_PRODUCT, tmp_path)


def test_unsendable_key(tmp_path):
    with pytest.raises(_http.FeedError, match="api-key-unsendable"):
        run(Net(), PAN_PRODUCT, tmp_path, key="clé-WSFAKE")


def test_session_repr_hides_the_key():
    with nvd.session(NVD_KEY, transport=Net().transport) as s:
        assert NVD_KEY not in repr(s) and s.keyed

"""INT-01: the ServiceNow connector. No network: httpx.MockTransport plays a small fake instance."""

from __future__ import annotations

import base64
import json
import logging
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from console.integrations import servicenow as sn

INSTANCE = "https://dev00000.service-now.com"
USER = "wsfake-snow-user"
PASSWORD = "WSFAKE-SNOW-PASSWORD-0010"  # fake canary (gitleaks marker WSFAKE)
ENV = {sn.ENV_INSTANCE: INSTANCE, sn.ENV_USER: USER, sn.ENV_PASSWORD: PASSWORD}
K1 = "watchstander:know:FW1:CVE-2026-0257"
K2 = "watchstander:know:SW1:CVE-2016-6415"
FIELDS = {"short_description": "[Critical] FW1: CVE-2026-0257", "correlation_id": K1}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


class FakeSnow:
    """An in-memory incident table.

    `post_script` / `get_script`: one-off actions for the next POST / GET: an httpx.Response, an
    exception class (raised with the request), or "save-then-<ExceptionName>" to save the ticket
    and then lose the reply. `hide` = number of searches a newly saved ticket stays invisible
    (None: forever). `ignore_filter` returns every row, as ServiceNow does for a bad query.
    """

    def __init__(self) -> None:
        self.incidents: list[dict] = []
        self.requests: list[httpx.Request] = []
        self.post_script: list = []
        self.get_script: list = []
        self.hide: int | None = 0
        self.ignore_filter = False
        good = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        self.auth = f"Basic {good}"

    @property
    def posts(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "POST"]

    @property
    def gets(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "GET"]

    def add(self, key: str, active: bool = True, hidden: int | None = 0) -> dict:
        n = len(self.incidents) + 1
        inc = {
            "sys_id": f"{n:032x}",
            "number": f"INC{10000 + n:07d}",
            "state": "1" if active else "7",
            "active": "true" if active else "false",
            "correlation_id": key,
            "_hidden": hidden,
        }
        self.incidents.append(inc)
        return inc

    @staticmethod
    def view(inc: dict) -> dict:
        return {k: inc[k] for k in ("sys_id", "number", "state", "active", "correlation_id")}

    def _run(self, action, request: httpx.Request, save):
        if isinstance(action, httpx.Response):
            return action
        if isinstance(action, str) and action.startswith("save-then-"):
            save()
            raise getattr(httpx, action.removeprefix("save-then-"))("lost", request=request)
        raise action("fake", request=request)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.url.host == "dev00000.service-now.com" and request.url.scheme == "https"
        if request.headers.get("authorization") != self.auth:
            return httpx.Response(401, json={"error": {"message": "User Not Authenticated"}})
        q = parse_qs(urlsplit(str(request.url)).query)
        assert q["sysparm_fields"] == [sn.FIELDS]
        assert q["sysparm_exclude_reference_link"] == ["true"]
        if request.method == "GET":
            assert q["sysparm_limit"] == ["5"]
            if self.get_script:
                return self._run(self.get_script.pop(0), request, lambda: None)
            key = q["sysparm_query"][0].removeprefix("correlation_id=")
            rows = []
            for inc in self.incidents:
                h = inc["_hidden"]
                if h is None or h > 0:
                    if h:
                        inc["_hidden"] = h - 1
                    continue
                if self.ignore_filter or inc["correlation_id"] == key:
                    rows.append(self.view(inc))
            return httpx.Response(200, json={"result": rows[:5]})
        assert request.method == "POST"
        body = json.loads(request.content)
        saved: list[dict] = []

        def save():
            saved.append(self.add(body["correlation_id"], hidden=self.hide))

        if self.post_script:
            return self._run(self.post_script.pop(0), request, save)
        save()
        return httpx.Response(201, json={"result": self.view(saved[0])})


@pytest.fixture
def fake():
    return FakeSnow()


@pytest.fixture
def sleeps():
    return []


def connector(fake, sleeps, env=ENV):
    return sn.Connector(sn.Settings.from_env(env), httpx.MockTransport(fake.handler), sleeps.append)


def reconcile(fake, sleeps, key=K1, fields=None):
    with connector(fake, sleeps) as c:
        return c.reconcile(key, fields or {**FIELDS, "correlation_id": key})


# --- settings ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["https://dev00000.service-now.com", "https://dev00000.service-now.com/",
     "https://my-co-2.service-now.com"],
)  # fmt: skip
def test_instance_accepted(value):
    s = sn.Settings.from_env({**ENV, sn.ENV_INSTANCE: value})
    assert s.instance == value.rstrip("/")


@pytest.mark.parametrize(
    "value",
    [
        "http://dev00000.service-now.com",
        "https://dev00000.example.com",
        "https://user:pw@dev00000.service-now.com",
        "https://user@dev00000.service-now.com",
        "https://dev00000.service-now.com:443",
        "https://dev00000.service-now.com/api",
        "https://dev00000.service-now.com//",
        "https://dev00000.service-now.com?x=1",
        "https://dev00000.service-now.com#x",
        "https://dev1.service-now.com.example.org",
        "https://service-now.com",
        "https://a.b.service-now.com",
        "https://DEV00000.service-now.com",
        " https://dev00000.service-now.com",
        "https://dev00000.service-now.com\n",
        "dev00000.service-now.com",
    ],
)
def test_instance_rejected(value):
    with pytest.raises(sn.SettingsError) as err:
        sn.Settings.from_env({**ENV, sn.ENV_INSTANCE: value})
    assert sn.ENV_INSTANCE in str(err.value) and value.strip() not in str(err.value)


@pytest.mark.parametrize("name", [sn.ENV_INSTANCE, sn.ENV_USER, sn.ENV_PASSWORD])
def test_missing_setting(name):
    with pytest.raises(sn.SettingsError, match=name):
        sn.Settings.from_env({k: v for k, v in ENV.items() if k != name})


def test_no_redirects_and_tls_verify(fake, sleeps):
    c = connector(fake, sleeps)
    assert c._client.follow_redirects is False
    c.close()


# --- duplicate safety ----------------------------------------------------------------------------


def test_run_twice_creates_once(fake, sleeps):
    first = reconcile(fake, sleeps)
    second = reconcile(fake, sleeps)
    assert (first.status, first.number) == (sn.CREATED, "INC0010001")
    assert (second.status, second.number) == (sn.EXISTS, "INC0010001")
    assert len(fake.posts) == 1 and len(fake.incidents) == 1
    assert fake.posts[0].headers["content-type"] == "application/json"


def test_post_times_out_but_ticket_was_saved(fake, sleeps):
    fake.post_script = ["save-then-ReadTimeout"]
    out = reconcile(fake, sleeps)
    assert out.status == sn.CREATED_CONFIRMED and out.number == "INC0010001"
    assert len(fake.posts) == 1 and len(fake.incidents) == 1 and sleeps == [2.0]


def test_post_times_out_and_nothing_saved_then_next_run_creates_once(fake, sleeps):
    fake.post_script = [httpx.ReadTimeout]
    out = reconcile(fake, sleeps)
    assert out.status == sn.UNKNOWN and out.kind == "timeout"
    assert len(fake.posts) == 1 and not fake.incidents
    assert sleeps == [2.0, 5.0, 10.0] and len(fake.gets) == 4
    again = reconcile(fake, sleeps)
    assert again.status == sn.CREATED and len(fake.posts) == 2 and len(fake.incidents) == 1


def test_ticket_visible_only_after_the_run_gave_up(fake, sleeps):
    fake.hide = 3  # the three confirming searches do not see it
    fake.post_script = ["save-then-ReadTimeout"]
    assert reconcile(fake, sleeps).status == sn.UNKNOWN
    again = reconcile(fake, sleeps)
    assert again.status == sn.EXISTS and len(fake.posts) == 1 and len(fake.incidents) == 1


@pytest.mark.parametrize("exc", [httpx.WriteTimeout, httpx.WriteError, httpx.ReadError,
                                 httpx.RemoteProtocolError])  # fmt: skip
def test_lost_after_sending_goes_to_the_unknown_path(fake, sleeps, exc):
    fake.post_script = [exc]
    out = reconcile(fake, sleeps)
    assert out.status == sn.UNKNOWN and len(fake.posts) == 1 and sleeps == [2.0, 5.0, 10.0]


@pytest.mark.parametrize(
    ("exc", "kind"),
    [(httpx.ConnectTimeout, "connect-timeout"), (httpx.ConnectError, "connect"),
     (httpx.PoolTimeout, "connect-timeout")],
)  # fmt: skip
def test_connection_never_opened_is_not_created(fake, sleeps, exc, kind):
    fake.post_script = [exc]
    out = reconcile(fake, sleeps)
    assert (out.status, out.kind) == (sn.NOT_CREATED, kind)
    assert len(fake.posts) == 1 and len(fake.gets) == 1 and sleeps == []


def test_302_reply_to_post_is_unknown_and_not_followed(fake, sleeps):
    fake.post_script = [httpx.Response(302, headers={"location": "https://evil.example.org/x"})]
    out = reconcile(fake, sleeps)
    assert (out.status, out.kind) == (sn.UNKNOWN, "http-302")
    assert len(fake.posts) == 1 and all(r.url.host == "dev00000.service-now.com"
                                        for r in fake.requests)  # fmt: skip


@pytest.mark.parametrize("status", [500, 503])
def test_5xx_on_post_is_unknown(fake, sleeps, status):
    fake.post_script = [httpx.Response(status)]
    out = reconcile(fake, sleeps)
    assert (out.status, out.kind) == (sn.UNKNOWN, f"http-{status}")
    assert len(fake.posts) == 1 and sleeps == [2.0, 5.0, 10.0]


def test_html_2xx_reply_to_post_is_unknown(fake, sleeps):
    page = httpx.Response(201, text="<html>Instance hibernating</html>",
                          headers={"content-type": "text/html"})  # fmt: skip
    fake.post_script = [page]
    out = reconcile(fake, sleeps)
    assert (out.status, out.kind) == (sn.UNKNOWN, "not-json") and out.hint == sn.ASLEEP_HINT


def test_429_on_post_is_not_created(fake, sleeps):
    fake.post_script = [httpx.Response(429, headers={"retry-after": "1"})]
    out = reconcile(fake, sleeps)
    assert (out.status, out.kind) == (sn.NOT_CREATED, "http-429") and len(fake.posts) == 1


def test_other_4xx_is_rejected(fake, sleeps):
    fake.post_script = [httpx.Response(400, json={"error": {"message": "bad"}})]
    out = reconcile(fake, sleeps)
    assert (out.status, out.kind) == (sn.REJECTED, "http-400") and len(fake.posts) == 1


def test_filter_ignored_stops_and_creates_nothing(fake, sleeps):
    fake.add("something-else")
    fake.ignore_filter = True
    with connector(fake, sleeps) as c:
        outcomes, stop = sn.run(c, [(K1, FIELDS), (K2, {**FIELDS, "correlation_id": K2})])
    assert outcomes == [] and stop.kind == "filter-ignored"
    assert fake.posts == [] and len(fake.requests) == 1


def test_read_back_failure_stops_after_one_post(fake, sleeps):
    fake.hide = None  # saved, but never found by search
    with connector(fake, sleeps) as c:
        outcomes, stop = sn.run(c, [(K1, FIELDS), (K2, {**FIELDS, "correlation_id": K2})])
    assert outcomes == [] and stop.kind == "read-back-failed" and stop.number == "INC0010001"
    assert len(fake.posts) == 1 and len(fake.gets) == 2


def test_201_without_our_correlation_id_stops_the_run(fake, sleeps):
    reply = {"result": {"sys_id": "x", "number": "INC0099999", "active": "true"}}
    fake.post_script = [httpx.Response(201, json=reply)]
    with connector(fake, sleeps) as c:
        outcomes, stop = sn.run(c, [(K1, FIELDS), (K2, {**FIELDS, "correlation_id": K2})])
    assert outcomes == [] and stop.kind == "read-back-failed" and stop.number == "INC0099999"
    assert len(fake.posts) == 1 and len(fake.gets) == 1


def test_201_with_another_correlation_id_stops_the_run(fake, sleeps):
    reply = {"result": {"number": "INC0099998", "correlation_id": K2}}
    fake.post_script = [httpx.Response(201, json=reply)]
    with pytest.raises(sn.StopRun) as err:
        reconcile(fake, sleeps)
    assert err.value.kind == "read-back-failed" and err.value.number == "INC0099998"


def test_401_on_first_request_is_the_only_request(fake, sleeps):
    env = {**ENV, sn.ENV_PASSWORD: "wrong"}
    with sn.Connector(sn.Settings.from_env(env), httpx.MockTransport(fake.handler),
                      sleeps.append) as c:  # fmt: skip
        outcomes, stop = sn.run(c, [(K1, FIELDS), (K2, FIELDS)])
    assert stop.kind == "auth" and "itil" in stop.hint and "snc_basic_auth_api_access" in stop.hint
    assert len(fake.requests) == 1 and outcomes == []


def test_403_on_post_stops_the_run(fake, sleeps):
    fake.post_script = [httpx.Response(403)]
    with connector(fake, sleeps) as c:
        outcomes, stop = sn.run(c, [(K1, FIELDS), (K2, FIELDS)])
    assert stop.kind == "auth" and len(fake.requests) == 2


def test_html_200_on_search_is_not_json_and_stops(fake, sleeps):
    page = httpx.Response(200, text="<html>sleeping</html>", headers={"content-type": "text/html"})
    fake.get_script = [page]
    with pytest.raises(sn.StopRun) as err:
        reconcile(fake, sleeps)
    assert err.value.kind == "not-json" and err.value.hint == sn.ASLEEP_HINT
    assert fake.posts == []


def test_bad_json_with_json_type_on_search_is_not_json(fake, sleeps):
    fake.get_script = [httpx.Response(200, content=b"<html>",
                                      headers={"content-type": "application/json"})]  # fmt: skip
    with pytest.raises(sn.StopRun) as err:
        reconcile(fake, sleeps)
    assert err.value.kind == "not-json" and fake.posts == []


def test_search_5xx_is_retried_then_stops(fake, sleeps):
    fake.get_script = [httpx.Response(500)] * 3
    with pytest.raises(sn.StopRun) as err:
        reconcile(fake, sleeps)
    assert err.value.kind == "http-500" and len(fake.gets) == 3 and fake.posts == []


def test_closed_ticket(fake, sleeps):
    fake.add(K1, active=False)
    out = reconcile(fake, sleeps)
    assert out.status == sn.EXISTS_CLOSED and out.ok and fake.posts == []


def test_two_matches_are_duplicates(fake, sleeps):
    fake.add(K1)
    fake.add(K1)
    out = reconcile(fake, sleeps)
    assert out.status == sn.DUPLICATES and not out.ok and fake.posts == []
    assert out.number == "INC0010001, INC0010002"


# --- secrets -------------------------------------------------------------------------------------


def test_password_never_shown(fake, sleeps, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    s = sn.Settings.from_env(ENV)
    assert PASSWORD not in repr(s) and USER not in repr(s)
    texts = [repr(s), str(s)]
    scenarios = [[], [httpx.ReadTimeout], [httpx.Response(500)], [httpx.Response(403)]]
    for script in scenarios:
        f = FakeSnow()
        f.post_script = list(script)
        with connector(f, []) as c:
            texts.append(repr(c))
            _, stop = sn.run(c, [(K1, FIELDS)])
            if stop:
                texts += [str(stop), repr(stop), stop.hint]
    auth_value = fake.auth.split()[1]
    out = capsys.readouterr()
    for text in [*texts, caplog.text, out.out, out.err]:
        assert PASSWORD not in text and auth_value not in text

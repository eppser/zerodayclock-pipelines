"""Fixes of the security review of 2026-12-27: each test is the attack it closes."""

import gzip
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg
import pytest

from tools import site_probe
from zdc_breach import http as bhttp
from zdc_breach import run as brun
from zdc_breach.reality_harvest import read_page
from zdc_kev.http import PoliteClient
from zdc_kev.run import snapshot_shrunk


def test_a_hostile_page_is_read_in_linear_time():
    for piece in ('<meta property="og:site_name" ', '<title', '<h1 ', '<script', '<meta content="', "<!--", "<a href='", "</", "<![CDATA["):
        t = time.monotonic()
        read_page((piece * 200_000)[:200_000])
        read_page((piece * 200_000)[:199_000] + ">")
        assert time.monotonic() - t < 5, piece


def test_the_page_reader_reads_what_the_expressions_read():
    p = read_page("""<html><head><TITLE lang=en> Acme &amp;  Co </TITLE><meta content="Acme" property='og:site_name'>
      <script>var x = "<title>no</title>"</script><style>p{}</style></head><body><h1>Hello <b>there</b></h1><p>Buy &lt;now&gt;</p></body></html>""")
    assert (p.title, p.site_name, p.h1) == ("Acme & Co", "Acme", "Hello there")
    assert p.text == "Acme & Co Hello there Buy <now>"
    q = read_page("<nav>menu</nav><header>top</header>body", skip=("script", "style", "nav", "header"))
    assert q.text == "body" and q.title is None and q.h1 is None and q.site_name is None
    assert read_page("no markup").text == "no markup"


def fetched(body):
    now = datetime.now(timezone.utc)
    return bhttp.Fetched("https://x.test", 200, body, None, now, now, {})


def test_an_escaped_nul_or_half_a_surrogate_never_reaches_the_database():
    assert fetched(rb'[{"a\u0000b": "x\u0000y\ud800z", "n": 1, "k": ["\ud83d\ude00", null]}]').json() == [{"ab": "xyz", "n": 1, "k": ["\U0001f600", None]}]


def test_a_failure_is_reported_without_its_text(monkeypatch, caplog):
    class Refused(psycopg.errors.NotNullViolation):
        sqlstate = "23502"
    e = Refused('null value ... Failing row contains (Secret Victim Ltd, leaked text)')
    assert brun.error_label(e) == "Refused (23502)"

    def boom(argv=None):
        raise e
    monkeypatch.setattr(brun, "_main", boom)
    assert brun.main([]) == 1
    assert "Secret Victim" not in caplog.text and "23502" in caplog.text
    src = Path(brun.__file__).read_text()
    assert not re.search(r"type\(e\).__name__\}: \{str\(e\)", src)


def test_a_truncated_catalogue_withdraws_nothing():
    assert snapshot_shrunk(1700, 1, 1000)
    assert snapshot_shrunk(1700, 1200, 1000)
    assert snapshot_shrunk(1700, 1695, 1000) is None
    assert snapshot_shrunk(3, 2, None) is None          # a handful of entries: a ratio says nothing


def client(handler, **kw):
    c = PoliteClient("t", per_minute=0, sleeper=lambda s: None, **kw)
    c._client._transport = httpx.MockTransport(handler)
    c._client._mounts = {}
    return c


def test_a_key_header_does_not_follow_a_redirect():
    seen = []

    def h(req):
        seen.append(req.url.host)
        return httpx.Response(302, headers={"Location": "https://evil.test/"}) if req.url.host == "nvd.test" else httpx.Response(200, json={"a": 1})
    r = client(h, headers={"apiKey": "k"}).get("https://nvd.test/")
    assert seen == ["nvd.test"] and not r.ok and "redirect" in r.error
    seen.clear()
    assert client(h).get("https://nvd.test/").ok and seen == ["nvd.test", "evil.test"]


def test_a_response_that_inflates_past_the_cap_is_refused():
    bomb = gzip.compress(b"0" * 5_000_000)
    calls = []

    def h(req):
        calls.append(1)
        return httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"})
    r = client(h, max_bytes=1_000_000).get("https://x.test/")
    assert not r.ok and "larger than" in r.error and len(calls) == 1
    assert client(h).get("https://x.test/").ok


def test_the_public_probe_does_not_name_an_open_door():
    R = site_probe.Result
    out = site_probe.public_view([R("deployment_admin:p", "fail", False, "1 open", {"open": ["https://abc.p.pages.dev"]}),
                                  R("anon_readable", "fail", False, "extra: secret_table", {"unexpected": ["secret_table"]}),
                                  R("pages:h", "fail", False, "not 200: / (500)", {"status": {"/": 500}})])
    text = json.dumps([[r.name, r.summary, r.detail] for r in out])
    assert "abc.p" not in text and "secret_table" not in text and "(500)" in text
    assert [r.passed for r in out] == [False] * 3


@pytest.mark.parametrize("on", ["on: [push, pull_request]", "on: pull_request_target", "on:\n  issue_comment:\n", "on:\n  - pull_request\n", "on:\n  workflow_run:\n"])
def test_the_public_tree_check_sees_every_spelling_of_a_trigger(on):
    f = Path(__file__).resolve().parents[2] / "public-pipelines" / "check_tree.py"
    if not f.exists():
        pytest.skip("private repository only")
    pattern = re.search(r"^TRIGGER = .*$", f.read_text(), re.M).group(0)
    ns = {"re": re}
    exec(pattern, ns)  # noqa: S102 - one constant from our own file
    assert ns["TRIGGER"].search(on)
    assert not ns["TRIGGER"].search("on:\n  schedule:\n  workflow_dispatch:\n")

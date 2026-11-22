"""Unit tests for scan_inputs.py (HAR → scanner inputs). No browser needed."""
import json
import os
import stat
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from crawl import in_scope
import scan_inputs as si

TARGET = "https://app.example.com/dashboard#/home"


def entry(method, url, status=200, headers=None, body=None, ctype=""):
    req = {"method": method, "url": url,
           "headers": [{"name": k, "value": v} for k, v in (headers or {}).items()]}
    if body is not None:
        req["postData"] = {"mimeType": ctype, "text": body}
    return {"request": req, "response": {"status": status}}


def har(*entries):
    return {"log": {"entries": list(entries)}}


COOKIES = [
    {"name": "sid", "value": "S1", "domain": "app.example.com"},
    {"name": "pref", "value": "dark", "domain": ".example.com"},
    {"name": "other", "value": "X", "domain": "evil.com"},
]


def plan(h, scope=None, cookies=COOKIES, auth=None, cap=100):
    return si.build_plan(h, TARGET, scope or [], in_scope, cookies, auth or {}, cap)


def test_cookie_domain_matching():
    assert si.cookie_matches_host("app.example.com", "app.example.com")
    assert si.cookie_matches_host(".example.com", "api.example.com")
    assert si.cookie_matches_host("example.com", "api.example.com")
    assert not si.cookie_matches_host("example.com", "notexample.com")
    assert not si.cookie_matches_host("", "app.example.com")


def test_target_first_with_fragment_stripped_and_host_cookies():
    p = plan(har())
    assert [x["url"] for x in p] == ["https://app.example.com/dashboard"]
    assert p[0]["headers"] == {"Cookie": "sid=S1; pref=dark"}


def test_no_cookies_no_headers():
    p = plan(har(), cookies=[])
    assert p[0]["headers"] == {}


def test_header_auth_applied_and_newlines_stripped():
    p = plan(har(), cookies=[], auth={"Authorization": "Bearer T\r\nX-Evil: 1"})
    assert p[0]["headers"] == {"Authorization": "Bearer T  X-Evil: 1"}


def test_other_in_scope_origins_added_out_of_scope_ignored():
    h = har(entry("GET", "https://api.example.com/v1/items?id=1"),
            entry("GET", "https://evil.com/x?a=1"),
            entry("GET", "https://app.example.com/search?q=a"))
    p = plan(h, scope=["https://app.example.com/*", "https://api.example.com/*"])
    assert [x["url"] for x in p] == ["https://app.example.com/dashboard", "https://api.example.com"]
    assert p[1]["headers"] == {"Cookie": "pref=dark"}  # sid is host-only to app
    assert len(p[0]["requests"]) == 1 and len(p[1]["requests"]) == 1


def test_request_selection_rules():
    h = har(
        entry("GET", "https://app.example.com/search?q=a"),
        entry("GET", "https://app.example.com/search?q=b"),          # same param names: dup
        entry("GET", "https://app.example.com/search?q=a&page=2"),   # new param set
        entry("GET", "https://app.example.com/about"),               # nothing to fuzz
        entry("GET", "https://app.example.com/app.js?v=3"),          # static
        entry("DELETE", "https://app.example.com/item?id=1"),        # destructive verb
        entry("GET", "https://app.example.com/x?y=1", status=0),     # no response
        entry("POST", "https://app.example.com/login", body="u=a&p=b",
              ctype="application/x-www-form-urlencoded"),
        entry("POST", "https://app.example.com/api", body='{"a":1}', ctype="application/json"),
        entry("POST", "https://app.example.com/api", body='{"a":2}', ctype="application/json"),
    )
    reqs = plan(h)[0]["requests"]
    got = [(r["request"]["method"], r["request"]["endpoint"]) for r in reqs]
    assert got == [
        ("GET", "https://app.example.com/search?q=a"),
        ("GET", "https://app.example.com/search?q=a&page=2"),
        ("POST", "https://app.example.com/login"),
        ("POST", "https://app.example.com/api"),
    ]


def test_cap_per_origin():
    h = har(*[entry("GET", f"https://app.example.com/p{i}?a=1") for i in range(10)])
    assert len(plan(h, cap=3)[0]["requests"]) == 3


def test_raw_request_format():
    e = entry("POST", "https://app.example.com/api/item?x=1",
              headers={"Cookie": "sid=S1", "Content-Type": "application/x-www-form-urlencoded",
                       "Content-Length": "999", "X-Custom": "v", ":authority": "app.example.com"},
              body="name=é", ctype="application/x-www-form-urlencoded")
    raw = plan(har(e))[0]["requests"][0]["request"]["raw"]
    head, body = raw.split("\r\n\r\n", 1)
    lines = head.split("\r\n")
    assert lines[0] == "POST /api/item?x=1 HTTP/1.1"
    assert lines[1] == "Host: app.example.com"
    assert "X-Custom: v" in lines and "Content-Length: 7" in lines
    assert not any(l.lower().startswith(("cookie:", ":authority")) for l in lines)
    assert "Content-Length: 999" not in lines
    assert body == "name=é"


def test_write_plan_files_and_permissions():
    h = har(entry("GET", "https://app.example.com/search?q=a"))
    with tempfile.TemporaryDirectory() as d:
        summary = si.write_plan(plan(h), d)
        assert summary == {"targets": 1, "authenticated_hosts": 1, "dast_requests": 1}
        assert open(os.path.join(d, "targets.txt")).read() == "0 https://app.example.com/dashboard\n"
        assert open(os.path.join(d, "0.headers")).read() == "Cookie: sid=S1; pref=dark\n"
        lines = open(os.path.join(d, "0.requests.jsonl")).read().splitlines()
        assert json.loads(lines[0])["request"]["method"] == "GET"
        sess = json.load(open(os.path.join(d, "session.json")))
        assert sess == {"hosts": {"app.example.com": {"Cookie": "sid=S1; pref=dark"}}}
        for name in ("0.headers", "session.json"):
            assert stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode) == 0o600


def test_write_plan_unauthenticated_has_no_header_files():
    with tempfile.TemporaryDirectory() as d:
        si.write_plan(plan(har(), cookies=[]), d)
        assert not os.path.exists(os.path.join(d, "0.headers"))
        assert json.load(open(os.path.join(d, "session.json"))) == {"hosts": {}}


def test_write_plan_clears_stale_files_from_previous_run():
    with tempfile.TemporaryDirectory() as d:
        si.write_plan(plan(har()), d)                 # authenticated run
        assert os.path.exists(os.path.join(d, "0.headers"))
        si.write_plan(plan(har(), cookies=[]), d)     # retrigger, session gone
        assert not os.path.exists(os.path.join(d, "0.headers"))

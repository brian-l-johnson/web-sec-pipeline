#!/usr/bin/env python3
"""Build the ZAP automation plan for one scan from the base plan and the crawl.

Environment:
  TARGET_URL    required
  OUTPUT_DIR    required, where report.json goes
  SCAN_PROFILE  passive | active | full (passive drops the activeScan job)
  SCOPE         JSON array of URL prefixes ("https://x/*" or "https://x/"),
                same semantics as the crawler. Empty = TARGET_URL's origin.
  CRAWL_DIR     optional, the crawler's output dir. If it has
                  capture.har              -> in-scope entries are imported into
                                              ZAP before spidering, so ZAP knows
                                              every URL and API call the browser made
                  scan-inputs/session.json -> replacer rules send the crawl's
                                              session headers (Cookie, auth) per host,
                                              so spider + active scan run logged in

Usage: gen_plan.py <base-plan.yaml> <out-plan.yaml>
Prints a one-line summary (never header values) to stdout.
"""
import json
import os
import re
import sys
from urllib.parse import urlsplit

import yaml


def origin_of(url):
    s = urlsplit(url)
    return f"{s.scheme}://{s.netloc}"


def scope_regexes(target_url, scope):
    """Crawler scope semantics as ZAP context include regexes."""
    if not scope:
        return [re.escape(origin_of(target_url)) + "(/.*)?"]
    out = []
    for p in scope:
        prefix = p[:-1] if p.endswith("/*") else p
        out.append(re.escape(prefix) + ".*")
    return out


def substitute(obj, values):
    if isinstance(obj, dict):
        return {k: substitute(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [substitute(v, values) for v in obj]
    if isinstance(obj, str):
        for k, v in values.items():
            obj = obj.replace("${" + k + "}", v)
    return obj


def normalize_entry(e, url):
    """ZAP's HAR import rebuilds a request line from method/url/httpVersion and
    fails the whole import (and makes ZAP exit non-zero, so the coordinator
    drops the report) on one malformed entry. Fill the fields it needs. ZAP
    replays over HTTP/1.1 regardless, so h2 entries are recorded as 1.1."""
    req = dict(e.get("request") or {})
    req["url"] = url
    req["method"] = str(req.get("method") or "GET").upper()
    req["httpVersion"] = "HTTP/1.1"
    req.setdefault("headers", [])
    req.setdefault("queryString", [])
    req.setdefault("cookies", [])
    req.setdefault("headersSize", -1)
    req.setdefault("bodySize", -1)
    resp = dict(e.get("response") or {})
    resp["httpVersion"] = "HTTP/1.1"
    resp.setdefault("status", 200)
    resp.setdefault("statusText", "")
    resp.setdefault("headers", [])
    resp.setdefault("cookies", [])
    resp.setdefault("content", {"size": 0, "mimeType": ""})
    resp.setdefault("redirectURL", "")
    resp.setdefault("headersSize", -1)
    resp.setdefault("bodySize", -1)
    out = dict(e)
    out["request"], out["response"] = req, resp
    out.setdefault("startedDateTime", "1970-01-01T00:00:00+00:00")
    out.setdefault("time", 0)
    out.setdefault("cache", {})
    out.setdefault("timings", {"send": 0, "wait": 0, "receive": 0})
    return out


def filtered_har(har_path, includes, out_path):
    """Write a HAR with only in-scope entries; returns (kept, origins)."""
    with open(har_path, encoding="utf-8") as f:
        har = json.load(f)
    pats = [re.compile(p) for p in includes]
    kept, origins = [], []
    for e in har.get("log", {}).get("entries", []):
        url = (e.get("request") or {}).get("url", "").split("#", 1)[0]
        if url and any(p.fullmatch(url) for p in pats):
            kept.append(normalize_entry(e, url))
            o = origin_of(url)
            if o not in origins:
                origins.append(o)
    har.setdefault("log", {})["entries"] = kept
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(har, f)
    return len(kept), origins


def replacer_job(hosts):
    rules = []
    for host, headers in sorted(hosts.items()):
        url_re = "https?://" + re.escape(host) + "(/.*)?"
        for name, value in headers.items():
            rules.append({
                "description": f"crawl session {name} for {host}",
                "url": url_re,
                "matchType": "req_header",
                "matchString": name,
                "matchRegex": False,
                "replacementString": value,
            })
    return {"type": "replacer", "name": "Crawl session headers",
            "parameters": {"deleteAllRules": True}, "rules": rules}


def build(base, env):
    target = env["TARGET_URL"].split("#", 1)[0]
    scope = json.loads(env.get("SCOPE") or "[]") or []
    profile = env.get("SCAN_PROFILE") or "passive"
    crawl_dir = env.get("CRAWL_DIR") or ""

    plan = substitute(base, {"TARGET_URL": target, "OUTPUT_DIR": env["OUTPUT_DIR"]})
    includes = scope_regexes(target, scope)
    ctx = plan["env"]["contexts"][0]
    ctx["includePaths"] = includes
    urls = [target]
    summary = {"profile": profile, "scope": includes}

    pre_jobs = []
    session_path = os.path.join(crawl_dir, "scan-inputs", "session.json") if crawl_dir else ""
    if session_path and os.path.exists(session_path):
        with open(session_path, encoding="utf-8") as f:
            hosts = (json.load(f) or {}).get("hosts") or {}
        if hosts:
            pre_jobs.append(replacer_job(hosts))
        summary["authenticated_hosts"] = sorted(hosts)

    har_path = os.path.join(crawl_dir, "capture.har") if crawl_dir else ""
    if har_path and os.path.exists(har_path):
        out_har = os.path.join(env.get("TMPDIR", "/tmp"), "crawl-in-scope.har")
        kept, origins = filtered_har(har_path, includes, out_har)
        if kept:
            pre_jobs.append({"type": "import", "name": "Import crawl HAR",
                             "parameters": {"type": "har", "fileName": out_har}})
            urls += [o for o in origins if o != origin_of(target)]
        summary["har_entries_imported"] = kept

    ctx["urls"] = urls
    jobs = [j for j in plan.get("jobs", [])
            if not (profile == "passive" and j.get("type") == "activeScan")]
    plan["jobs"] = pre_jobs + jobs
    return plan, summary


def main():
    base_path, out_path = sys.argv[1], sys.argv[2]
    with open(base_path, encoding="utf-8") as f:
        base = yaml.safe_load(f)
    plan, summary = build(base, os.environ)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        yaml.safe_dump(plan, f, default_flow_style=False, sort_keys=False)
    print("[zap-runner] plan: " + json.dumps(summary))


if __name__ == "__main__":
    main()

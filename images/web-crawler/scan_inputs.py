"""
Turn the crawl's HAR capture and browser session into inputs for the scanners.

The crawler is the only stage that holds a logged-in session and knows which
URLs the app really uses (including XHR/API calls a spider never finds). This
module writes that knowledge to <OUTPUT_DIR>/scan-inputs/ so the ZAP and Nuclei
jobs can scan the same surface, authenticated:

  targets.txt          "<idx> <url>" per line. Line 0 is TARGET_URL; the rest are
                       other in-scope origins the browser talked to.
  <idx>.headers        "Name: value" per line: Cookie for that host plus any
                       header-type auth. Passed to nuclei with -H <file>.
                       Only written when there is something to send.
  <idx>.requests.jsonl Recorded in-scope requests with parameters, in nuclei's
                       jsonl input format, for DAST (-im jsonl -dast).
  session.json         {"hosts": {host: {header: value}}} for ZAP replacer rules.

The .headers files and session.json carry live session credentials, so they
are written 0600. The coordinator deletes scan-inputs/ once both scanners have
finished.

Pure functions only, so the selection logic is unit-tested without a browser.
"""
from __future__ import annotations

import json
import os
import shutil
from urllib.parse import parse_qsl, urlsplit

# Responses for these are not worth fuzzing and would dominate the request list.
STATIC_EXTENSIONS = {
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm",
    ".mp3", ".pdf", ".zip", ".gz",
}
# DAST replays each request many times with payloads. Never do that to verbs
# whose normal effect is destructive.
DAST_METHODS = {"GET", "POST"}
# Request headers not copied into raw requests: transport-level, recomputed by
# nuclei, or (Cookie) stripped by nuclei from jsonl input anyway and supplied
# per host through the .headers file instead.
DROP_REQUEST_HEADERS = {
    "host", "content-length", "connection", "keep-alive", "proxy-connection",
    "transfer-encoding", "te", "upgrade", "accept-encoding", "cookie",
    "if-none-match", "if-modified-since", "priority",
}


def origin_of(url: str) -> str:
    s = urlsplit(url)
    return f"{s.scheme}://{s.netloc}"


def strip_fragment(url: str) -> str:
    return url.split("#", 1)[0]


def cookie_matches_host(cookie_domain: str, host: str) -> bool:
    """Browser-style domain match: ".example.com" and "example.com" both cover
    example.com and its subdomains."""
    d = (cookie_domain or "").lstrip(".").lower()
    h = host.lower()
    return bool(d) and (h == d or h.endswith("." + d))


def _clean(value: str) -> str:
    # Header values come from the browser; never let one inject a new line.
    return str(value).replace("\r", " ").replace("\n", " ").strip()


def headers_for_host(host: str, cookies: list, auth_headers: dict) -> dict:
    """Headers a scanner should send to `host` to act as the crawl's session."""
    out = {_clean(k): _clean(v) for k, v in (auth_headers or {}).items()
           if k.lower() not in ("host", "cookie", "content-length")}
    jar = [c for c in cookies or [] if cookie_matches_host(c.get("domain", ""), host)]
    if jar:
        out["Cookie"] = "; ".join(f"{_clean(c['name'])}={_clean(c['value'])}" for c in jar)
    return out


def _is_static(path: str) -> bool:
    last = path.rsplit("/", 1)[-1].lower()
    return "." in last and "." + last.rsplit(".", 1)[-1] in STATIC_EXTENSIONS


def _request_key(method: str, url: str, content_type: str, body: str) -> tuple:
    s = urlsplit(url)
    qnames = tuple(sorted(k for k, _ in parse_qsl(s.query, keep_blank_values=True)))
    bnames: tuple = ()
    if body and "x-www-form-urlencoded" in content_type:
        bnames = tuple(sorted(k for k, _ in parse_qsl(body, keep_blank_values=True)))
    elif body and "json" in content_type:
        try:
            parsed = json.loads(body)
            bnames = tuple(sorted(parsed)) if isinstance(parsed, dict) else ("<json>",)
        except ValueError:
            bnames = ("<body>",)
    elif body:
        bnames = ("<body>",)
    return (method, s.scheme, s.netloc, s.path, qnames, bnames)


def to_nuclei_jsonl(method: str, url: str, headers: list, body: str) -> dict:
    """One request in nuclei's jsonl input format. nuclei parses `raw`; the
    other fields are informational."""
    s = urlsplit(url)
    path = (s.path or "/") + (f"?{s.query}" if s.query else "")
    kept = [(h["name"], _clean(h["value"])) for h in headers
            if h["name"].lower() not in DROP_REQUEST_HEADERS and not h["name"].startswith(":")]
    lines = [f"{method} {path} HTTP/1.1", f"Host: {s.netloc}"]
    lines += [f"{k}: {v}" for k, v in kept]
    if body:
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
    raw = "\r\n".join(lines) + "\r\n\r\n" + (body or "")
    return {
        "request": {
            "method": method,
            "endpoint": url,
            "headers": dict(kept),
            "body": body or "",
            "raw": raw,
        }
    }


def build_plan(har: dict, target_url: str, scope: list, in_scope, cookies: list,
               auth_headers: dict, max_requests_per_origin: int = 100) -> list:
    """Return [{"url", "host", "headers", "requests"}], target first.

    `in_scope(url, target_url, scope)` is crawl.in_scope, passed in so scope
    semantics stay defined in one place.
    """
    target_url = strip_fragment(target_url)
    target_origin = origin_of(target_url)
    entries = (har or {}).get("log", {}).get("entries", [])

    origins: list = []
    requests: dict = {}
    seen: set = set()
    for e in entries:
        req = e.get("request") or {}
        url = strip_fragment(req.get("url", ""))
        if not url or not in_scope(url, target_url, scope):
            continue
        o = origin_of(url)
        if o != target_origin and o not in origins:
            origins.append(o)

        method = str(req.get("method", "GET")).upper()
        status = (e.get("response") or {}).get("status", 0)
        if method not in DAST_METHODS or not status or _is_static(urlsplit(url).path):
            continue
        post = req.get("postData") or {}
        body = post.get("text") or ""
        ctype = (post.get("mimeType") or "").lower()
        if not urlsplit(url).query and not body:
            continue  # nothing for DAST to fuzz
        key = _request_key(method, url, ctype, body)
        if key in seen:
            continue
        seen.add(key)
        bucket = requests.setdefault(o, [])
        if len(bucket) < max_requests_per_origin:
            bucket.append(to_nuclei_jsonl(method, url, req.get("headers") or [], body))

    plan = []
    for url in [target_url] + sorted(origins):
        o = origin_of(url)
        host = urlsplit(url).hostname or ""
        plan.append({
            "url": url,
            "host": urlsplit(url).netloc,
            "headers": headers_for_host(host, cookies, auth_headers),
            "requests": requests.get(o, []),
        })
    return plan


def _write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def write_plan(plan: list, out_dir: str) -> dict:
    """Write scan-inputs files. Returns a small summary for logging.

    Clears out_dir first: on a retriggered job, a stale <idx>.headers from the
    previous run would otherwise hand scanners an old session."""
    shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir, exist_ok=True)
    targets, hosts = [], {}
    n_requests = 0
    for idx, item in enumerate(plan):
        targets.append(f"{idx} {item['url']}")
        if item["headers"]:
            _write_private(os.path.join(out_dir, f"{idx}.headers"),
                           "".join(f"{k}: {v}\n" for k, v in item["headers"].items()))
            hosts[item["host"]] = item["headers"]
        if item["requests"]:
            with open(os.path.join(out_dir, f"{idx}.requests.jsonl"), "w", encoding="utf-8") as f:
                for r in item["requests"]:
                    f.write(json.dumps(r) + "\n")
            n_requests += len(item["requests"])
    with open(os.path.join(out_dir, "targets.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(targets) + "\n")
    _write_private(os.path.join(out_dir, "session.json"), json.dumps({"hosts": hosts}, indent=2))
    return {"targets": len(plan), "authenticated_hosts": len(hosts), "dast_requests": n_requests}

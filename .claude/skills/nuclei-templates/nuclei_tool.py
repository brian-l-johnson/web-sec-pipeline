#!/usr/bin/env python3
"""Author, check, test and install custom Nuclei templates.

Subcommands:
  scaffold   Generate a template skeleton from a captured flow or a request file
  validate   Run `nuclei -validate` on one or more templates
  lint       Quality / false-positive checks that nuclei itself does not do
  replay     Offline test: serve a recorded response + control responses locally
  test       Live test against in-scope URLs that should / should not match
  install    Validate + lint, then copy into the engagement or pipeline template dir
  list       Show installed custom templates

Reuses engagement.py, scope.py and flow_store.py from the sibling zap-pentest skill.
Output is JSON on stdout (human-readable progress goes to stderr) so results can be
piped, except `scaffold`, which prints the YAML it wrote.
"""
import argparse
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent
REPO_ROOT = SKILL_DIR.parents[2]
ZAP_SKILL = SKILL_DIR.parent / "zap-pentest"
PIPELINE_TEMPLATES = REPO_ROOT / "images" / "nuclei-runner" / "custom-templates"

sys.path.insert(0, str(ZAP_SKILL))

SEVERITIES = ["info", "low", "medium", "high", "critical", "unknown"]
# Request headers that are transport noise or session-specific; never baked into a template.
DROP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "transfer-encoding",
    "keep-alive", "proxy-connection", "te", "upgrade-insecure-requests",
    "if-none-match", "if-modified-since", "priority",
}
AUTH_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "x-csrf-token"}
STATE_CHANGING = {"PUT", "DELETE", "PATCH"}
GENERIC_WORDS = {
    "error", "admin", "root", "true", "false", "success", "ok", "user", "password",
    "login", "html", "json", "null", "index", "test", "debug", "token", "id",
}


def log(msg):
    print(msg, file=sys.stderr)


def die(msg, code=2):
    log(f"ERROR: {msg}")
    sys.exit(code)


# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------

def find_nuclei() -> str:
    candidates = [
        os.environ.get("NUCLEI_PATH"),
        shutil.which("nuclei"),
        str(Path.home() / "go" / "bin" / "nuclei"),
        "/opt/local/bin/nuclei",
        "/opt/homebrew/bin/nuclei",
        "/usr/local/bin/nuclei",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return c
    die("nuclei not found. Install it (brew/port install nuclei, or "
        "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest) or set NUCLEI_PATH")


def load_engagement(required: bool):
    """Return (cfg, engagement_dir) or (None, None) when no engagement.yaml is present."""
    path = os.environ.get("ENGAGEMENT_YAML", "engagement.yaml")
    if not Path(path).exists():
        if required:
            die(f"{Path(path).resolve()} not found. Run from the engagement directory "
                "or set ENGAGEMENT_YAML.")
        return None, None
    import engagement as eng
    cfg = eng.load(path)
    return cfg, eng.engagement_dir(cfg)


def require_yaml():
    try:
        import yaml
        return yaml
    except ImportError:
        die("PyYAML not installed. Run: pip install pyyaml")


def yq(s) -> str:
    """Quote a scalar for YAML. JSON string syntax is valid YAML double-quoted syntax."""
    return json.dumps(str(s), ensure_ascii=False)


def run_nuclei(args, timeout=600):
    cmd = [find_nuclei(), "-duc", "-nc"] + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        die(f"nuclei timed out after {timeout}s: {' '.join(cmd)}")
    return r


def read_jsonl(path: Path) -> list:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def summarize_hit(h: dict) -> dict:
    return {
        "template_id": h.get("template-id"),
        "matched_at": h.get("matched-at"),
        "matcher_name": h.get("matcher-name"),
        "extracted": h.get("extracted-results"),
    }


# ---------------------------------------------------------------------------
# scaffold
# ---------------------------------------------------------------------------

def load_request(args) -> tuple:
    """Return (request dict, response dict or None, source note)."""
    if args.flow:
        from flow_store import FlowStore
        cfg, edir = load_engagement(required=True)
        flow = FlowStore(edir).get_flow(args.flow)
        if not flow:
            die(f"flow {args.flow} not found in {edir}/flows")
        return flow["request"], flow.get("response"), f"flow {args.flow}"
    if args.request_file:
        text = Path(args.request_file).read_text()
        if args.request_file.endswith(".json"):
            d = json.loads(text)
            return d.get("request", d), d.get("response"), args.request_file
        return parse_raw_request(text, args.base_url), None, args.request_file
    die("give --flow ID or --request-file FILE")


def parse_raw_request(text: str, base_url: str) -> dict:
    """Parse a raw HTTP/1.1 request (as copied from Burp/ZAP/devtools)."""
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    method, target, *_ = lines[0].split(" ")
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    if target.startswith("http"):
        url = target
    else:
        host = headers.get("Host") or headers.get("host")
        if base_url:
            url = base_url.rstrip("/") + target
        elif host:
            url = f"https://{host}{target}"
        else:
            die("raw request has no Host header; pass --base-url")
    return {"method": method, "url": url, "headers": headers, "body": body}


def slugify(s: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
    return s or "custom-check"


def cmd_scaffold(args):
    req, resp, source = load_request(args)
    parsed = urllib.parse.urlparse(req["url"])
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    tid = slugify(args.id or (Path(args.out).stem if args.out else None)
                  or args.name or f"{req['method']}-{parsed.path}")
    name = args.name or "TODO: human-readable name"
    cfg, _ = load_engagement(required=False)
    author = args.author or (cfg or {}).get("engagement", {}).get("tester") or "web-sec-pipeline"
    tags = ",".join(t for t in (args.tags or "").split(",") if t) or "custom"
    if "custom" not in tags.split(","):
        tags += ",custom"

    headers, dropped_auth = {}, []
    for k, v in (req.get("headers") or {}).items():
        lk = k.lower()
        if lk in DROP_HEADERS or lk.startswith(":"):
            continue
        if lk in AUTH_HEADERS and not args.keep_auth:
            dropped_auth.append(k)
            continue
        headers[k] = v

    L = [f"id: {tid}", "", "info:", f"  name: {yq(name)}", f"  author: {yq(author)}",
         f"  severity: {args.severity}", "  description: |",
         "    TODO: what is wrong, why it matters, and what a match proves.",
         "  reference:", "    - TODO: advisory / CWE / writeup URL"]
    if args.cwe:
        L += ["  classification:", f"    cwe-id: {args.cwe.upper()}"]
    L += ["  metadata:", "    verified: false", f"    source: {yq(source)}"]
    if cfg:
        L.append(f"    engagement: {yq(cfg['engagement']['name'])}")
    L += [f"  tags: {tags}", "", "http:", f"  - method: {req['method'].upper()}",
          "    path:", f"      - {yq('{{RootURL}}' + path)}"]
    if headers:
        L.append("    headers:")
        L += [f"      {k}: {yq(v)}" for k, v in headers.items()]
    if req.get("body"):
        L.append(f"    body: {yq(req['body'])}")
    L += ["", "    matchers-condition: and", "    matchers:",
          "      - type: word", "        part: body", "        words:",
          "          - \"TODO: string present only in the vulnerable response\""]
    status = (resp or {}).get("status_code")
    if status:
        L += ["      - type: status", "        status:", f"          - {status}"]
    text = "\n".join(L) + "\n"

    out = Path(args.out) if args.out else Path.cwd() / f"{tid}.yaml"
    if out.exists() and not args.force:
        die(f"{out} exists (use --force to overwrite)")
    out.write_text(text)
    log(f"wrote {out}")
    if dropped_auth:
        log(f"dropped session headers {dropped_auth}; pass --keep-auth only for engagement-local "
            "templates, and prefer `test --session` to inject auth at run time")
    if resp:
        log(f"recorded response: status={resp.get('status_code')} "
            f"body={len(resp.get('body') or '')} bytes — pick matchers from it, then run "
            f"`replay {out.name} {'--flow ' + args.flow if args.flow else '--response FILE'}`")
    print(text)


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------

def validate_paths(paths) -> dict:
    results = {}
    for p in paths:
        r = run_nuclei(["-validate", "-t", str(p)], timeout=120)
        out = "\n".join(ln for ln in (r.stdout + r.stderr).splitlines()
                        if ln.startswith("[") and "Started metrics" not in ln)
        errors = [ln for ln in out.splitlines()
                  if re.search(r"\b(ERR|FTL|error|could not)\b", ln, re.I)
                  and "sonic" not in ln]
        results[str(p)] = {"ok": r.returncode == 0 and not errors, "output": out[-2000:]}
    return results


def cmd_validate(args):
    res = validate_paths(args.templates)
    print(json.dumps(res, indent=2))
    sys.exit(0 if all(v["ok"] for v in res.values()) else 1)


# ---------------------------------------------------------------------------
# lint
# ---------------------------------------------------------------------------

def iter_template_files(paths):
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(list(p.rglob("*.yaml")) + list(p.rglob("*.yml")))
        else:
            yield p


def lint_file(path: Path) -> list:
    yaml = require_yaml()
    issues = []

    def add(level, msg):
        issues.append({"level": level, "msg": msg})

    raw = path.read_text()
    try:
        t = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        return [{"level": "error", "msg": f"YAML parse error: {e}"}]
    if not isinstance(t, dict):
        return [{"level": "error", "msg": "template is not a YAML mapping"}]

    if "TODO" in raw:
        add("error", "unresolved TODO placeholders")

    tid = t.get("id", "")
    if not tid:
        add("error", "missing id")
    elif not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(tid)):
        add("error", f"id '{tid}' must be lowercase letters, digits and dashes")
    elif tid != path.stem:
        add("warn", f"id '{tid}' does not match filename '{path.stem}'")

    info = t.get("info") or {}
    for field in ("name", "author", "severity", "description", "tags"):
        if not info.get(field):
            add("error", f"info.{field} missing")
    sev = str(info.get("severity", "")).lower()
    if sev and sev not in SEVERITIES:
        add("error", f"info.severity '{sev}' not one of {SEVERITIES}")
    if sev == "info":
        add("warn", "severity info: the pipeline runner only runs low+ and local_runner "
                    "defaults to medium+, so this template will be skipped unless asked for")
    if sev in ("high", "critical") and not (info.get("reference") or info.get("classification")):
        add("warn", "high/critical template without reference or classification")
    if not (info.get("metadata") or {}).get("verified"):
        add("info", "metadata.verified is false — set true once replay + live test pass")

    if "requests" in t:
        add("warn", "'requests:' is deprecated in nuclei v3 — use 'http:'")
    blocks = t.get("http") or t.get("requests") or []
    if not blocks:
        other = [k for k in ("dns", "tcp", "network", "ssl", "headless", "code", "file",
                             "javascript", "websocket", "whois") if k in t]
        if other:
            add("warn", f"non-HTTP protocol {other}: lint only checks http blocks; "
                        "the pipeline runner only loads the http/ tree plus custom-templates")
        else:
            add("error", "no http: request blocks")

    if "{{interactsh-url}}" in raw or "interactsh" in raw:
        add("warn", "uses interactsh: both runners pass -no-interactsh, so OOB matchers never fire")
    for b in blocks:
        for p in b.get("path") or []:
            if re.match(r"https?://", str(p)):
                add("error", f"hard-coded host in path '{p}' — use {{{{BaseURL}}}}/{{{{RootURL}}}}")
        for r in b.get("raw") or []:
            m = re.search(r"^Host:\s*(.+)$", str(r), re.M | re.I)
            if m and "{{" not in m.group(1):
                add("error", f"hard-coded Host header in raw request: {m.group(1).strip()}")

    for i, b in enumerate(blocks, 1):
        where = f"http[{i}]"
        method = str(b.get("method", "")).upper()
        raws = b.get("raw") or []
        methods = {method} if method else set()
        methods |= {str(r).lstrip().split(" ", 1)[0].upper() for r in raws}
        if methods & STATE_CHANGING:
            add("warn", f"{where}: state-changing method {sorted(methods & STATE_CHANGING)} — "
                        "install --to pipeline refuses unless metadata.allow-state-changing: true")
        for hk, hv in (b.get("headers") or {}).items():
            if hk.lower() in AUTH_HEADERS and "{{" not in str(hv):
                add("warn", f"{where}: literal {hk} header — credentials in a template leak "
                            "and expire; inject at run time with -H / `test --session`")
        for r in raws:
            if re.search(r"^(Cookie|Authorization):\s*(?!.*\{\{)", str(r), re.M | re.I):
                add("warn", f"{where}: literal Cookie/Authorization in raw request")

        matchers = b.get("matchers") or []
        if not matchers:
            if not b.get("extractors"):
                add("error", f"{where}: no matchers")
            continue
        if len(matchers) > 1 and b.get("matchers-condition") != "and":
            add("warn", f"{where}: {len(matchers)} matchers combined with OR (the default) — "
                        "usually you want matchers-condition: and")
        positive = [m for m in matchers if not m.get("negative")]
        types = {m.get("type") for m in positive}
        if types and types <= {"status", "size"}:
            add("error", f"{where}: only status/size matchers — almost every server will "
                         "match; add a content matcher (word/regex/dsl)")
        if "status" not in types and not any("status_code" in str(m.get("dsl")) for m in positive):
            add("info", f"{where}: no status matcher — consider pinning it to cut soft-404 noise")
        for m in positive:
            if m.get("type") == "word" and m.get("part") in (None, "body", "all", "response"):
                words = m.get("words") or []
                cond = m.get("condition", "or")
                weak = [w for w in words if len(str(w)) < 6 or str(w).lower() in GENERIC_WORDS]
                if weak and (cond == "or" or len(weak) == len(words)):
                    add("warn", f"{where}: weak word(s) {weak} — short/generic strings appear "
                                "in unrelated pages")
            if m.get("type") == "regex":
                for rx in m.get("regex") or []:
                    if str(rx).strip() in (".*", ".+", "") or len(str(rx)) < 6:
                        add("warn", f"{where}: very broad regex '{rx}'")
                    try:
                        re.compile(str(rx))
                    except re.error:
                        pass  # Go RE2 syntax differs; nuclei -validate is authoritative
            if m.get("type") == "word" and m.get("part") in (None, "body", "all"):
                # matcher words that also appear in what we send are reflection-prone
                sent = " ".join(str(x) for x in (b.get("path") or []) + raws + [b.get("body") or ""])
                refl = [w for w in m.get("words") or [] if len(str(w)) >= 4 and str(w) in sent]
                if refl:
                    add("warn", f"{where}: matcher word(s) {refl} also appear in the request — "
                                "any server that echoes input will match (check replay ctrl-reflect)")
    return issues


def lint_paths(paths) -> dict:
    return {str(f): lint_file(f) for f in iter_template_files(paths)}


def cmd_lint(args):
    res = lint_paths(args.templates)
    print(json.dumps(res, indent=2))
    errs = sum(1 for v in res.values() for i in v if i["level"] == "error")
    warns = sum(1 for v in res.values() for i in v if i["level"] == "warn")
    log(f"{len(res)} template(s): {errs} error(s), {warns} warning(s)")
    sys.exit(1 if errs or (args.strict and warns) else 0)


# ---------------------------------------------------------------------------
# replay (offline)
# ---------------------------------------------------------------------------

CONTROL_PAGE = ("<!doctype html><html><head><title>Welcome</title></head><body>"
                "<h1>Welcome</h1><p>This is a generic page with no vulnerable content."
                "</p></body></html>")


def make_handler(scenario: dict, seen: list):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _serve(self):
            n = int(self.headers.get("Content-Length") or 0)
            body_in = self.rfile.read(n).decode("utf-8", "replace") if n else ""
            seen.append({"method": self.command, "path": self.path,
                         "headers": dict(self.headers), "body": body_in[:2000]})
            if scenario["kind"] == "reflect":
                body = (f"<html><body>Not found: {self.path}<pre>{self.requestline}\n"
                        f"{self.headers}\n{body_in}</pre></body></html>")
                status, headers = 200, {"Content-Type": "text/html"}
            else:
                status, headers, body = scenario["status"], scenario["headers"], scenario["body"]
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            for k, v in headers.items():
                if k.lower() not in ("content-length", "transfer-encoding",
                                     "content-encoding", "connection"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _serve

    return H


def run_scenario(template: str, scenario: dict, extra_args) -> dict:
    seen = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(scenario, seen))
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "hits.jsonl"
            r = run_nuclei(["-t", template, "-u", f"http://127.0.0.1:{port}",
                            "-jsonl", "-o", str(out), "-ni", "-silent",
                            "-timeout", "5", "-retries", "0"] + extra_args, timeout=180)
            hits = read_jsonl(out)
    finally:
        srv.shutdown()
        srv.server_close()
    return {"matched": bool(hits), "hits": [summarize_hit(h) for h in hits],
            "requests_seen": len(seen), "requests": seen[:5],
            "nuclei_stderr": "\n".join(ln for ln in r.stderr.splitlines()
                                       if "sonic" not in ln)[-800:] if not hits else ""}


def load_response(args) -> dict:
    if args.flow:
        from flow_store import FlowStore
        _, edir = load_engagement(required=True)
        flow = FlowStore(edir).get_flow(args.flow)
        if not flow:
            die(f"flow {args.flow} not found")
        resp = flow["response"]
    elif args.response:
        d = json.loads(Path(args.response).read_text())
        resp = d.get("response", d)
    else:
        die("give --flow ID or --response FILE (JSON with status_code, headers, body)")
    return {"kind": "static", "status": int(resp.get("status_code", 200)),
            "headers": resp.get("headers") or {}, "body": resp.get("body") or ""}


def cmd_replay(args):
    recorded = load_response(args)
    scenarios = [("recorded", recorded, True)]
    if args.negative_response:
        d = json.loads(Path(args.negative_response).read_text())
        d = d.get("response", d)
        scenarios.append(("negative-recorded",
                          {"kind": "static", "status": int(d.get("status_code", 200)),
                           "headers": d.get("headers") or {}, "body": d.get("body") or ""}, False))
    scenarios += [
        ("ctrl-404", {"kind": "static", "status": 404, "headers": {"Content-Type": "text/html"},
                      "body": "<html><body><h1>404 Not Found</h1></body></html>"}, False),
        ("ctrl-generic-200", {"kind": "static", "status": 200,
                              "headers": {"Content-Type": "text/html"}, "body": CONTROL_PAGE}, False),
        ("ctrl-same-status", {"kind": "static", "status": recorded["status"],
                              "headers": {"Content-Type": "text/html"}, "body": CONTROL_PAGE}, False),
        ("ctrl-redirect", {"kind": "static", "status": 302,
                           "headers": {"Location": "/login", "Content-Type": "text/html"},
                           "body": ""}, False),
        ("ctrl-reflect", {"kind": "reflect"}, args.expect_reflect),
    ]
    extra = ["-debug"] if args.debug else []
    results, ok = {}, True
    for name, sc, expect in scenarios:
        log(f"replay: {name} (expect {'match' if expect else 'no match'})")
        res = run_scenario(args.template, sc, extra)
        res["expected_match"] = expect
        res["pass"] = res["matched"] == expect
        if name != "recorded":
            res.pop("requests", None)
        ok &= res["pass"]
        results[name] = res
    print(json.dumps({"template": args.template, "pass": ok, "scenarios": results}, indent=2))
    if results["recorded"]["requests_seen"] == 0:
        log("WARN: template sent no requests — check -t path and that it is not filtered out")
    sys.exit(0 if ok else 1)


# ---------------------------------------------------------------------------
# test (live)
# ---------------------------------------------------------------------------

def cmd_test(args):
    cfg, _ = load_engagement(required=False)
    urls = [(u, True) for u in args.match] + [(u, False) for u in args.no_match]
    if not urls:
        die("give at least one --match or --no-match URL")
    if cfg:
        from scope import ScopeChecker
        sc = ScopeChecker(cfg)
        out = [u for u, _ in urls if not sc.is_in_scope(u)]
        if out:
            die(f"out of scope per engagement.yaml: {out}")
    elif not args.no_scope_file:
        die("no engagement.yaml here, so scope cannot be checked. Run from the engagement "
            "directory, or pass --no-scope-file after confirming the targets are authorized.")

    extra = []
    if args.session:
        import engagement as eng
        s = eng.session(cfg, args.session)
        for k, v in (s.get("headers") or {}).items():
            extra += ["-H", f"{k}: {v}"]
        if s.get("cookies"):
            extra += ["-H", "Cookie: " + "; ".join(f"{k}={v}" for k, v in s["cookies"].items())]
    if args.debug:
        extra.append("-debug")
    rl = (cfg or {}).get("httpx", {}).get("request_delay_ms")
    extra += ["-rl", str(args.rate_limit or (max(1, 1000 // rl) if rl else 5))]

    results, ok = [], True
    for url, expect in urls:
        log(f"test: {url} (expect {'match' if expect else 'no match'})")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "hits.jsonl"
            r = run_nuclei(["-t", args.template, "-u", url, "-jsonl", "-o", str(out),
                            "-ni", "-silent"] + extra, timeout=args.timeout)
            hits = read_jsonl(out)
        res = {"url": url, "expected_match": expect, "matched": bool(hits),
               "pass": bool(hits) == expect, "hits": [summarize_hit(h) for h in hits]}
        if args.debug:
            res["debug"] = r.stderr[-4000:]
        ok &= res["pass"]
        results.append(res)
    print(json.dumps({"template": args.template, "pass": ok, "results": results}, indent=2))
    sys.exit(0 if ok else 1)


# ---------------------------------------------------------------------------
# install / list
# ---------------------------------------------------------------------------

def dest_dir(where: str) -> Path:
    if where == "pipeline":
        return PIPELINE_TEMPLATES
    _, edir = load_engagement(required=True)
    return edir / "nuclei-templates"


def pipeline_problems(t: dict, issues: list, stem: str, check_filename: bool = True) -> list:
    """Rules for templates that run on every pipeline scan, beyond validate/lint.

    Shared by `install --to pipeline` and `check-pipeline` (CI), so a template
    edited by hand in custom-templates/ is held to the same rules.
    """
    info = t.get("info") or {}
    meta = info.get("metadata") or {}
    out = [f"lint: {i['msg']}" for i in issues if i["level"] == "error"]
    if meta.get("verified") is not True:
        out.append("metadata.verified must be true (pass replay + live test first)")
    if any("state-changing" in i["msg"] for i in issues) and meta.get("allow-state-changing") is not True:
        out.append("uses PUT/DELETE/PATCH and would run on every scheduled scan; if that is really "
                   "intended, set metadata.allow-state-changing: true")
    if any("literal" in i["msg"] for i in issues):
        out.append("contains literal credentials; the pipeline image is shared, remove them")
    if str(info.get("severity", "")).lower() == "info":
        out.append("severity info never runs in the pipeline (the runner uses low+)")
    if check_filename and t.get("id") and t["id"] != stem:
        out.append(f"file name must be {t['id']}.yaml (what install writes)")
    return out


def cmd_check_pipeline(args):
    """CI gate for images/nuclei-runner/custom-templates/."""
    yaml = require_yaml()
    root = Path(args.dir)
    if not root.is_dir():
        die(f"{root} is not a directory")
    files = list(iter_template_files([root]))
    res = {}
    validated = validate_paths(files) if files else {}
    for f in files:
        issues = lint_file(f)
        try:
            t = yaml.safe_load(f.read_text())
        except yaml.YAMLError:
            t = None
        problems = [] if validated[str(f)]["ok"] else ["nuclei -validate failed: " + validated[str(f)]["output"][-500:]]
        problems += pipeline_problems(t, issues, f.stem) if isinstance(t, dict) else \
            [f"lint: {i['msg']}" for i in issues if i["level"] == "error"]
        res[str(f.relative_to(root))] = {"ok": not problems, "problems": problems,
                                        "warnings": [i["msg"] for i in issues if i["level"] == "warn"]}
    stray = sorted(str(p.relative_to(root)) for p in root.rglob("*")
                   if p.is_file() and p.suffix not in (".yaml", ".yml") and p.name != "README.md")
    bad = sum(1 for v in res.values() if not v["ok"])
    print(json.dumps({"dir": str(root), "templates": res, "stray_files": stray}, indent=2))
    log(f"{len(res)} template(s), {bad} failing" + (f", {len(stray)} stray file(s)" if stray else ""))
    sys.exit(1 if bad or stray else 0)


def cmd_install(args):
    yaml = require_yaml()
    src = Path(args.template)
    v = validate_paths([src])[str(src)]
    if not v["ok"]:
        print(json.dumps({"installed": False, "reason": "validate failed", "output": v["output"]}))
        sys.exit(1)
    issues = lint_file(src)
    errors = [i for i in issues if i["level"] == "error"]
    if errors:
        print(json.dumps({"installed": False, "reason": "lint errors", "issues": errors}, indent=2))
        sys.exit(1)
    t = yaml.safe_load(src.read_text())
    if args.to == "pipeline":
        problems = pipeline_problems(t, issues, src.stem, check_filename=False)
        if problems:
            die("not installable into the pipeline:\n  - " + "\n  - ".join(problems))
    d = dest_dir(args.to)
    d.mkdir(parents=True, exist_ok=True)
    dst = d / f"{t['id']}.yaml"
    if dst.exists() and not args.force:
        die(f"{dst} exists (use --force to replace)")
    shutil.copy2(src, dst)
    res = {"installed": True, "path": str(dst),
           "warnings": [i["msg"] for i in issues if i["level"] == "warn"]}
    if args.to == "pipeline":
        res["next"] = ("rebuild the nuclei-runner image: docker build -f "
                       "images/nuclei-runner/Dockerfile -t nuclei-runner:dev images/nuclei-runner/")
    else:
        res["next"] = ("set nuclei.custom_templates_path in engagement.yaml to "
                       f"{d} so local_runner.py picks it up")
    print(json.dumps(res, indent=2))


def cmd_list(args):
    yaml = require_yaml()
    out = {}
    dirs = {"pipeline": PIPELINE_TEMPLATES}
    _, edir = load_engagement(required=False)
    if edir:
        dirs["engagement"] = edir / "nuclei-templates"
    for where, d in dirs.items():
        rows = []
        for f in iter_template_files([d]) if d.exists() else []:
            try:
                t = yaml.safe_load(f.read_text()) or {}
            except yaml.YAMLError:
                t = {}
            info = t.get("info") or {}
            rows.append({"id": t.get("id"), "severity": info.get("severity"),
                         "name": info.get("name"),
                         "verified": (info.get("metadata") or {}).get("verified", False),
                         "path": str(f)})
        out[where] = {"dir": str(d), "templates": rows}
    print(json.dumps(out, indent=2))


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scaffold", help="template skeleton from a flow or request file")
    p.add_argument("--flow", help="flow_id from the zap-pentest flow store")
    p.add_argument("--request-file", help="raw HTTP request, or JSON {request, response}")
    p.add_argument("--base-url", help="scheme://host for a raw request without absolute URL")
    p.add_argument("--id")
    p.add_argument("--name")
    p.add_argument("--severity", default="medium", choices=SEVERITIES)
    p.add_argument("--tags", help="comma-separated; 'custom' is always added")
    p.add_argument("--cwe", help="e.g. CWE-200")
    p.add_argument("--author")
    p.add_argument("--keep-auth", action="store_true",
                   help="keep Cookie/Authorization headers (engagement-local templates only)")
    p.add_argument("--out")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_scaffold)

    p = sub.add_parser("validate", help="nuclei -validate")
    p.add_argument("templates", nargs="+")
    p.set_defaults(fn=cmd_validate)

    p = sub.add_parser("lint", help="quality and false-positive checks")
    p.add_argument("templates", nargs="+")
    p.add_argument("--strict", action="store_true", help="fail on warnings too")
    p.set_defaults(fn=cmd_lint)

    p = sub.add_parser("replay", help="offline test against recorded + control responses")
    p.add_argument("template")
    p.add_argument("--flow")
    p.add_argument("--response", help="JSON file with status_code, headers, body")
    p.add_argument("--negative-response", help="JSON response from a fixed/non-vulnerable host")
    p.add_argument("--expect-reflect", action="store_true",
                   help="the check is reflection-based (e.g. XSS), so ctrl-reflect should match")
    p.add_argument("--debug", action="store_true")
    p.set_defaults(fn=cmd_replay)

    p = sub.add_parser("test", help="live test against in-scope URLs")
    p.add_argument("template")
    p.add_argument("--match", action="append", default=[], help="URL that should match")
    p.add_argument("--no-match", action="append", default=[], help="URL that should not match")
    p.add_argument("--session", help="engagement.yaml session to inject headers/cookies from")
    p.add_argument("--rate-limit", type=int, help="requests/second (default from engagement)")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--no-scope-file", action="store_true",
                   help="allow running without engagement.yaml (targets confirmed authorized)")
    p.add_argument("--debug", action="store_true")
    p.set_defaults(fn=cmd_test)

    p = sub.add_parser("install", help="validate + lint, then copy into place")
    p.add_argument("template")
    p.add_argument("--to", choices=["engagement", "pipeline"], required=True)
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_install)

    p = sub.add_parser("check-pipeline",
                       help="CI: validate, lint and apply the pipeline install rules to a directory")
    p.add_argument("dir", nargs="?", default=str(PIPELINE_TEMPLATES))
    p.set_defaults(fn=cmd_check_pipeline)

    p = sub.add_parser("list", help="installed custom templates")
    p.set_defaults(fn=cmd_list)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()

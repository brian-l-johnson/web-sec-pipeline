# Nuclei v3 template reference

This is a condensed reference for writing HTTP templates. `nuclei -validate`
is the authority on syntax. When in doubt, look at a similar template in
`~/nuclei-templates/http/`, for example with
`grep -rl "actuator" ~/nuclei-templates/http | head`.

## Skeleton

```yaml
id: kebab-case-id            # must equal the filename stem
info:
  name: "Human readable name"
  author: "you"
  severity: medium           # info | low | medium | high | critical
  description: |
    What is wrong, why it matters, what a match proves.
  reference:
    - https://...
  classification:
    cwe-id: CWE-200
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N   # optional
  metadata:
    verified: false          # true only after replay + live test pass
  tags: exposure,custom      # comma-separated; keep `custom`

http:                        # `requests:` is the deprecated v2 name
  - method: GET
    path:
      - "{{BaseURL}}/path"
    matchers-condition: and
    matchers: [...]
```

## Request forms

**Structured** (preferred for simple requests):

```yaml
  - method: POST
    path:
      - "{{BaseURL}}/api/search"
    headers:
      Content-Type: application/json
    body: '{"q":"{{randstr}}"}'
    redirects: false         # default; set true + max-redirects: 3 to follow
```

**Raw** (exact header ordering, odd methods, or several requests in one block):

```yaml
  - raw:
      - |
        POST /api/search HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"q":"test"}
```

Keep `Host: {{Hostname}}`. Never write a literal host.

URL variables:

| variable | value for input `https://a.example:8443/app/x?y=1` |
|---|---|
| `{{BaseURL}}` | `https://a.example:8443/app/x?y=1` (the input as given) |
| `{{RootURL}}` | `https://a.example:8443` |
| `{{Hostname}}` | `a.example:8443` |
| `{{Host}}` | `a.example` |
| `{{Path}}` | `/app/x` |
| `{{Scheme}}` | `https` |

- Use `{{RootURL}}/absolute/path` for a path captured from a specific app, which
  is what `scaffold` emits.
- Use `{{BaseURL}}/relative` for generic checks that should work under any base
  path. The pipeline passes the target URL, which may include a path.
- `{{randstr}}` gives a random token for each run. Use it as a canary to show
  that something is reflected or stored, rather than matching on a fixed
  payload string.

Other request options:
- `stop-at-first-match: true` stops a block as soon as one path matches.
- `payloads:` plus `attack: batteringram | pitchfork | clusterbomb` iterate
  over values.
- `variables:` defines reusable values.

## Matchers

```yaml
    matchers-condition: and          # default is OR, which is almost never what you want
    matchers:
      - type: word
        part: body                   # body | header | all | response
        condition: and               # all words must appear (default OR)
        case-insensitive: true
        words: ["\"propertySources\"", "\"activeProfiles\""]

      - type: regex
        part: body
        regex: ['(?m)^\[core\]']     # Go RE2: no lookbehind or backreferences

      - type: status
        status: [200]

      - type: word                   # look-alike exclusion
        part: header
        words: ["text/html"]
        negative: true

      - type: dsl
        dsl:
          - "status_code == 200 && contains(to_lower(content_type), 'json')"
          - "len(body) > 100"
        condition: and

      - type: size
        size: [0]                    # rarely useful alone
```

Useful dsl helpers: `contains`, `contains_all`, `regex`, `len`, `to_lower`,
`status_code`, `content_type`, `content_length`, `duration` (seconds, for
time-based checks), `header`, `body`, and `all_headers`.

In a multi-request block, a request's values carry a numeric suffix:
`status_code_1`, `body_2`. Setting `req-condition: true` lets one matcher
compare across requests.

## Extractors and chaining

```yaml
http:
  - method: GET
    path: ["{{RootURL}}/config.json"]
    extractors:
      - type: json                   # json | regex | kval | xpath | dsl
        name: debug_path
        internal: true               # pass to later requests and don't report
        json: [".debugPath"]

  - method: GET
    path: ["{{RootURL}}{{debug_path}}"]
    matchers: [...]
```

- Extractors without `internal` add their values to the result as
  `extracted-results`. That's useful evidence, but never extract full secrets
  into pipeline output.
- Cookies are reused between requests in a template by default. Set
  `disable-cookie: true` to turn that off.
- For conditional logic between requests, use `flow: http(1) && http(2)`.

## False-positive rules

These are what `lint` and `replay` enforce:

1. **Never rely on status alone.** Many apps return 200 for every path (SPAs,
   soft-404s, catch-all routes). Always add a content matcher. Status codes
   only narrow the match.
2. **Use AND for content matchers.** If you have several matchers, set
   `matchers-condition: and`. Within a word matcher, use `condition: and` when
   the words together are the proof.
3. **Use specific indicators.** Good indicators are structural tokens like
   `"propertySources"`, `[core]` combined with `repositoryformatversion`, a
   stack-trace frame, or a version banner with a version regex. Bad ones are
   `error`, `admin`, `root`, `password`, `true`, and anything under about 6
   characters.
4. **Exclude look-alikes with `negative: true`.** For example, an HTML
   content-type on an endpoint that should return JSON or plain text, or the
   app's own "not found" or login page text.
5. **Never match what you sent.** If the matcher looks for the payload, a server
   that echoes the request (an error page showing the URL, a debug page) will
   match. Instead, match the *effect*: an evaluated result (`{{7*7}}` producing
   `49`), an unencoded dangerous context, or a `{{randstr}}` canary in a place
   that proves the bug. `ctrl-reflect` in replay tests for this.
6. **Pin the content type when it matters.** A JSON or config leak served as
   `text/html` is usually an error page.
7. **Time-based checks:** require `duration >= N` on the payload request *and*
   a fast baseline request in the same template. Expect jitter in the pipeline.
8. **No interactsh.** Both runners pass `-no-interactsh`, so out-of-band checks
   silently never match. Use an in-band signal instead.
9. **Severity reflects the proven impact**, not the theoretical worst case. The
   runners skip `info`.

## Pipeline vs engagement templates

| | engagement | pipeline |
|---|---|---|
| location | `~/engagements/<name>/nuclei-templates/` | `images/nuclei-runner/custom-templates/` |
| runs | on demand (`local_runner.py nuclei --custom-only`) | every scan of every target |
| app-specific paths | fine | avoid (generic checks only) |
| auth | injected at run time (`test --session`, `-H`) | none; scans run unauthenticated |
| methods | anything in scope | read-only; PUT/DELETE/PATCH need explicit override |
| `verified: true` | recommended | required by `install` |

## Handy nuclei flags

`nuclei_tool.py` already passes the flags it needs. These are for running
nuclei by hand:

```
-t <file|dir>   -u <url>   -validate   -debug / -debug-req / -debug-resp
-jsonl -o out.jsonl   -ni (no interactsh)   -duc (no update check)
-H "Header: v"   -rl 5 (rate limit)   -severity low,medium   -tags x,y
```

Run nuclei with stdin closed (`</dev/null`) when you script it. Otherwise it
waits to read targets from a non-tty stdin.

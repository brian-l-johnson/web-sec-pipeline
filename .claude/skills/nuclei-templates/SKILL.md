---
name: nuclei-templates
description: Write, check and test custom Nuclei templates, then install them for one engagement or for every pipeline scan. Use when the user wants a Nuclei check, template or detection for an issue, wants to turn a zap-pentest flow or finding into a repeatable check, or wants to fix a noisy or false-positive custom template.
---

# Nuclei Templates Skill

Turns a confirmed issue (usually a request/response pair captured by the
`zap-pentest` skill) into a Nuclei template, and proves it is accurate before it
runs anywhere. All commands go through `nuclei_tool.py`:

```bash
NT=.claude/skills/nuclei-templates/nuclei_tool.py   # path from the repo root
python $NT --help
```

Read `REFERENCE.md` before writing matchers. It covers template syntax for
nuclei v3 and the rules for avoiding false positives.

## Setup check

```bash
nuclei -version              # needs v3.x; NUCLEI_PATH overrides discovery
python -c "import yaml"      # PyYAML (pip install pyyaml), same as zap-pentest
ls engagement.yaml           # needed for --flow, test, install --to engagement
```

Run from the engagement directory (or set `ENGAGEMENT_YAML`) so flows, scope
and sessions resolve. Without an `engagement.yaml` you can still scaffold from
a request file, validate, lint and replay. You can't run a live `test` without
one unless you pass `--no-scope-file` after the user confirms the target is
authorized.

## Workflow

Follow these steps in order. Don't skip a step because the template "looks right".

### 1. Collect evidence

You need three things before writing anything:

- **The trigger**: the exact request that shows the issue. Get it from a flow
  (`python ../zap-pentest/flow_store.py get <flow_id>`), a finding's evidence, or
  a raw request the user pastes.
- **The proof**: the response content that is only present when the issue
  exists. A status code is not proof.
- **A negative**: what a non-vulnerable response looks like. Use a patched
  host, a different target, or a fixed endpoint. If none exists, the replay
  controls stand in for it, but say so.

Also decide where the template will go:
- **engagement**: app-specific paths and parameters, auth allowed at run time,
  and it runs only when you ask.
- **pipeline**: baked into the `nuclei-runner` image and run against **every**
  target on every scheduled scan. It must be generic, read-only and free of
  credentials, with severity `low` or higher.

### 2. Scaffold

```bash
python $NT scaffold --flow <flow_id> --out actuator-env.yaml \
    --name "Spring Boot Actuator env exposed" --severity high \
    --cwe CWE-215 --tags springboot,exposure
# or: --request-file req.txt [--base-url https://host]   (raw HTTP request)
# or: --request-file flow.json                           ({request, response})
```

This writes the request as a `{{RootURL}}`-relative path with the noisy
headers removed. Session headers (Cookie, Authorization, …) are removed too,
unless you pass `--keep-auth`; use that only for engagement templates. The
output has `TODO` placeholders, and lint fails until all of them are replaced.

### 3. Write the matchers

Edit the YAML by hand. Follow the matcher rules in `REFERENCE.md`. In short:
- Combine matchers with `matchers-condition: and`.
- Match at least one specific content indicator, plus the status code.
- Add a `negative: true` matcher for the look-alike case, such as a soft-404
  page or an HTML login page.
- Never match on strings that the request itself sends.

Fill in `description` and `reference`. Leave `metadata.verified: false` for now.

### 4. Validate and lint

```bash
python $NT validate actuator-env.yaml   # nuclei's own parser; must pass
python $NT lint actuator-env.yaml       # errors must be fixed; read every warning
```

Lint catches things nuclei accepts but that cause problems:
- matchers that only check status or size
- OR'd matchers
- short or generic words
- words that are also in the request, so any echoing server matches
- hard-coded hosts
- literal credentials
- interactsh, which never fires because both runners disable it
- `info` severity, which the runners skip
- PUT/DELETE/PATCH

### 5. Replay offline (required before any live traffic)

```bash
python $NT replay actuator-env.yaml --flow <flow_id> \
    [--negative-response fixed.json] [--expect-reflect] [--debug]
```

This runs the template against a local server in several scenarios, one at a
time:

| scenario | serves | expect |
|---|---|---|
| `recorded` | the captured vulnerable response | match |
| `negative-recorded` | `--negative-response`, if given | no match |
| `ctrl-404` | plain 404 | no match |
| `ctrl-generic-200` | generic HTML 200 | no match |
| `ctrl-same-status` | generic HTML with the recorded status | no match |
| `ctrl-redirect` | 302 → /login | no match |
| `ctrl-reflect` | 200 echoing the request path, headers and body | no match¹ |

¹ For checks where reflection *is* the vulnerability (reflected XSS, header
injection), pass `--expect-reflect`. Make sure the matcher still requires the
dangerous context, such as an unencoded `<script>`, and not just the payload text.

`requests` in the `recorded` result shows exactly what nuclei sent. Compare it
with the original flow. If `recorded` doesn't match, run with `--debug`.

A multi-step template (one that extracts a value and then uses it) gets the
same recorded body for every request. If its earlier steps need different
responses, replay can't test it well, so lean on the live test instead.

### 6. Live test (in scope only)

```bash
python $NT test actuator-env.yaml \
    --match https://staging.myapp.com \
    --no-match https://patched.myapp.com \
    [--session standard-user] [--rate-limit 5] [--debug]
```

Every URL is checked against `engagement.yaml` scope, and the command refuses
to run if any is out of scope. `--session` injects that session's headers and
cookies at run time, so credentials never go into the template. The default
rate limit comes from `httpx.request_delay_ms`.

**Stop and ask the user** if:
- a live test would send state-changing requests to a host they haven't
  confirmed is OK for that,
- or the only "negative" available is a production host.

### 7. Mark verified and install

Set `metadata.verified: true` only after replay and the live test both pass.
Then install it:

```bash
python $NT install actuator-env.yaml --to engagement   # <engagement>/nuclei-templates/
python $NT install actuator-env.yaml --to pipeline     # images/nuclei-runner/custom-templates/
python $NT list
```

`install` runs validate and lint again. It refuses on any lint error. For
`--to pipeline` it also refuses when the template:
- isn't verified,
- contains literal credentials,
- uses PUT/DELETE/PATCH (allow it by setting `metadata.allow-state-changing: true` in the
  template, so the decision is recorded where CI can see it),
- or has severity `info`, which the runner never executes.

CI runs `nuclei_tool.py check-pipeline` on `images/nuclei-runner/custom-templates/` with the
same rules, plus a check that each file is named `<id>.yaml`, so a hand-edited template fails
the image build.

After installing:
- **engagement**: set `nuclei.custom_templates_path` in `engagement.yaml` to
  the directory install printed. Then
  `python ../zap-pentest/local_runner.py nuclei <url> --custom-only` (or
  `NucleiRunner.run(custom_only=True)`) runs just those templates.
- **pipeline**: rebuild the image
  (`docker build -f images/nuclei-runner/Dockerfile -t nuclei-runner:dev images/nuclei-runner/`)
  and commit the template. Image tags are bumped in `~/dev/homelab-gitops`,
  not in this repo.

### 8. Record it

If the template came from a zap-pentest finding, add the template path to that
finding's notes. Mention to the user that `findings.py` can push the finding to
the coordinator. Pipeline hits come back on their own as `tool: nuclei` findings,
with `template-id` set to the template's `id`.

## Fixing a noisy template

1. Get one false-positive hit (the `matched-at` URL from the coordinator UI or
   from `nuclei-output/`).
2. Save that response as JSON (`{status_code, headers, body}`). You can use
   `httpx_client.py` to fetch it, which also stores it as a flow.
3. Run `replay <template> --flow <true-positive flow> --negative-response fp.json`.
   This should now fail on `negative-recorded`.
4. Tighten the matchers until every scenario passes, then live test again and
   reinstall with `--force`.

## Files

| file | purpose |
|---|---|
| `nuclei_tool.py` | CLI: scaffold / validate / lint / replay / test / install / list |
| `REFERENCE.md` | nuclei v3 template syntax and matcher rules for avoiding false positives |
| `examples/git-config-exposure.yaml` | single-request check with a negative header matcher |
| `examples/debug-endpoint-token-leak.yaml` | two-step check: internal extractor → dsl matcher |

# Custom Nuclei templates

Templates in this directory are baked into the `nuclei-runner` image at
`/custom-templates` and run on **every** pipeline scan, alongside the community
`http/` templates. Each one must therefore be generic (not tied to one app),
non-destructive, and free of credentials.

Don't add files here by hand. Use the skill, which validates, lints and
checks `metadata.verified` first:

```bash
python .claude/skills/nuclei-templates/nuclei_tool.py install <template>.yaml --to pipeline
```

The runner only executes templates with severity `low` or higher.

CI (`build-web-tools.yml`) runs `nuclei_tool.py check-pipeline` on this directory
before building the image. Every template must pass `nuclei -validate` (the
version in the runner's base image), have no lint errors, have
`metadata.verified: true`, be named `<id>.yaml`, contain no credentials, and
not use PUT/DELETE/PATCH unless `metadata.allow-state-changing: true`. Files
other than templates and this README fail the check.

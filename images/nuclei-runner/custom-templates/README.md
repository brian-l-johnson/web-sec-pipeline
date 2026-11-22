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

# Pinned: CI validates custom templates with this same nuclei (build-web-tools.yml).
# Dependabot proposes upgrades.
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb

# Community templates are cloned at build time, deliberately unpinned: the
# weekly scheduled rebuild (build-web-tools.yml) is what keeps them current.
# The commit is recorded so each scan's log says which templates it ran.
RUN apk add --no-cache git \
 && git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /nuclei-templates \
 && git -C /nuclei-templates log -1 --format='%H %cs' > /nuclei-templates/.build-commit \
 && chmod -R a+r /nuclei-templates \
 && apk del git

# Create non-root user and symlink templates into their home dir.
# Nuclei v3 resolves -t paths relative to $HOME/nuclei-templates/ so the
# symlink makes the system-wide clone discoverable without -ud tricks.
RUN addgroup -g 1000 scanner \
 && adduser -D -u 1000 -G scanner scanner \
 && mkdir -p /home/scanner \
 && ln -sf /nuclei-templates /home/scanner/nuclei-templates

ENV HOME=/home/scanner

# Repo-maintained templates (see custom-templates/README.md). Run alongside http/.
COPY custom-templates/ /custom-templates/
RUN chmod -R a+r /custom-templates

COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

USER scanner

ENTRYPOINT ["/app/entrypoint.sh"]

FROM data.forgejo.org/forgejo/runner:13.3.0@sha256:99467ac759767c1e47088d766dc452d70a64cd737b077e9a374cf97927c2f015

USER root
RUN apk upgrade --no-cache && apk add --no-cache bash ca-certificates curl git jq nodejs npm

LABEL org.opencontainers.image.source="https://git.apps.d00s.org/infra/images" \
      org.opencontainers.image.description="Hardened Forgejo Actions runner with the tools used by d00s BuildKit workflows"

USER 1000:1000
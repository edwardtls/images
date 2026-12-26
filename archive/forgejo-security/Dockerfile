FROM code.forgejo.org/forgejo/forgejo:15.0.14-rootless@sha256:76676e68161612c8e55fea0e85a6e7977ffd8896b997702e48b523f7a0eb4c51

ARG BUILD_DATE
ARG VCS_REF

USER root

# Refresh every runtime package on the pinned base image’s Alpine branch.
RUN apk upgrade --no-cache && apk audit --no-cache

LABEL org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="https://git.apps.d00s.org/infra/images" \
      org.opencontainers.image.title="Forgejo security-patched runtime"

USER 1000:1000
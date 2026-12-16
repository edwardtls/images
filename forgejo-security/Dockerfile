FROM code.forgejo.org/forgejo/forgejo:15.0.13-rootless@sha256:cbc61d715e12a8306ec1d97f9a518ac030a620abceef8f1f41c035f7444cfa15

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
FROM code.forgejo.org/forgejo/forgejo:15.0.13-rootless@sha256:cbc61d715e12a8306ec1d97f9a518ac030a620abceef8f1f41c035f7444cfa15

ARG BUILD_DATE
ARG VCS_REF

USER root

# Refresh the OpenSSH client packages from the upstream image's Alpine
# branch without replacing Forgejo or its entrypoint.
RUN apk upgrade --no-cache \
      openssh-client-common \
      openssh-client-default \
      openssh-keygen \
    && apk audit --no-cache

LABEL org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="https://git.apps.d00s.org/infra/images" \
      org.opencontainers.image.title="Forgejo security-patched runtime"

USER 1000:1000
FROM data.forgejo.org/forgejo/runner:13.3.0@sha256:99467ac759767c1e47088d766dc452d70a64cd737b077e9a374cf97927c2f015

USER root
RUN apk upgrade --no-cache && apk add --no-cache bash ca-certificates curl git jq nodejs

# Keep npm on the supported 11.x release line with refreshed bundled dependencies.
RUN curl -fsSL https://registry.npmjs.org/npm/-/npm-11.21.3.tgz -o /tmp/npm.tgz \
    && echo "e427fe8c4f9772d6e11ffce338ea970be8adcbb79e73f4e4938425dfcb5feb0fb586da76c183c7984e1cd51d44b370d8db6ec0735e3e48bae5609c2406271b4e  /tmp/npm.tgz" | sha512sum -c - \
    && mkdir -p /usr/local/lib/node_modules/npm \
    && tar -xzf /tmp/npm.tgz -C /usr/local/lib/node_modules/npm --strip-components=1 \
    && ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && rm /tmp/npm.tgz && npm --version && npx --version

LABEL org.opencontainers.image.source="https://git.apps.d00s.org/infra/images" \
      org.opencontainers.image.description="Hardened Forgejo Actions runner with the tools used by d00s BuildKit workflows"

USER 1000:1000
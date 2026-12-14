# Forgejo security-patched runtime

This image is a deliberately small derivative of the pinned upstream Forgejo
rootless image. It keeps Forgejo, its entrypoint and its non-root runtime
unchanged and upgrades only Alpine runtime packages for which a security fix
is available before the next Forgejo release.

The OpenSSH client package refresh keeps the fix for CVE-2026-123158.
The upstream Forgejo 15.0.13 binary includes
`github.com/andybalholm/brotli` 1.2.7, which fixes GO-2026-6888.

The weekly image workflow rebuilds the derivative without cache, publishes it
to the internal Harbor project with SBOM and provenance attestations, and lets
Harbor scan it. GitOps must pin both the immutable tag and digest before the
image reaches the cluster.

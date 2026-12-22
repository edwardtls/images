# GitOps toolbox

The Forgejo workflow builds Linux amd64 and arm64 images nightly at 02:43 UTC
and on toolbox changes to main. Both variants run the CLI and manifest smoke
tests before upload. The dated tag and digest are recorded in the run summary.
Harbor scans both variants with Trivy. A failed scan or Critical finding holds
the `nightly` tag at its previous digest.

The `oc` CLI targets OpenShift 5.0.0. Use `argocd` for OpenShift GitOps
(3.5.12) and `argocd-prod` for the production Argo CD (3.6.6). The standalone
`kubectl` targets the production Kubernetes minor version. Update upstream
versions and SHA-256 values in `tools.lock` together, and review base image
digest updates in the Containerfile. Each rebuild applies current Ubuntu
package updates.

## Run with rootless Podman

Log in to Harbor with a pull-capable account. Run these commands from the
checkout you want to work in. On a central Linux host, each operator runs
Podman under their own account and the mounted paths belong to that host.

```sh
podman login harbor.apps.d00s.org
podman pull harbor.apps.d00s.org/d00s/gitops-toolbox:nightly
podman run --rm -it --userns=keep-id:uid=10001,gid=10001 \
  -v "$PWD:/workspace" \
  harbor.apps.d00s.org/d00s/gitops-toolbox:nightly
```

For cluster access, mount a dedicated kubeconfig using
`-v "$HOME/.kube/toolbox-config:/run/kubeconfig:ro" -e KUBECONFIG=/run/kubeconfig`.
Use a self-contained kubeconfig or mount any certificate files it references.
Authenticate to Vault and Argo CD at runtime. Mount your Git config or forward
an SSH agent when needed. The image contains no user credentials. Use a dated
digest from a build summary for a repeatable session.

# kubevet

Static review of Kubernetes YAML manifests. It reads Deployments, StatefulSets,
DaemonSets, Pods, Jobs, CronJobs, ReplicaSets and RBAC objects without a
cluster and points at the fields that make a workload or a binding risky:
privileged containers, host namespaces, hostPath mounts, added capabilities,
containers that can still become root, plaintext secrets in env, wildcard RBAC
rules, `cluster-admin` bindings and bindings to anonymous users.

Standard library only, with a small YAML reader built for the subset that
Kubernetes manifests use (block mappings and sequences, inline lists, quoted
scalars, comments, block scalars, multi-document files).

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `privileged-container` | high | `securityContext.privileged: true`. |
| `host-namespace` | high | `hostNetwork`, `hostPID` or `hostIPC` is true. |
| `host-path-volume` | high | A volume mounts a `hostPath`. |
| `dangerous-capability` | high | `capabilities.add` contains ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE, SYS_RAWIO, DAC_READ_SEARCH, SYS_BOOT or MAC_ADMIN. |
| `rbac-wildcard` | high | A Role or ClusterRole rule uses `*` in verbs, resources or apiGroups. |
| `cluster-admin-binding` | high | A RoleBinding or ClusterRoleBinding points at the `cluster-admin` ClusterRole. |
| `anonymous-binding` | high | A binding grants access to `system:anonymous` or `system:unauthenticated`. |
| `runs-as-root` | medium | `runAsUser: 0`, or neither the container nor the pod sets `runAsNonRoot: true`. |
| `privilege-escalation` | medium | `allowPrivilegeEscalation` is not set to false. |
| `plaintext-secret-env` | medium | An env var whose name looks like a secret (password, token, api_key, ...) uses a literal `value` instead of `valueFrom`. The value is never printed. |
| `seccomp-unconfined` | medium | `seccompProfile.type: Unconfined` on the pod or a container. |
| `image-tag-latest` | low | Image has no tag or uses `:latest`. Digest-pinned images are not reported. |
| `missing-resource-limits` | low | Container has no `resources.limits`. |
| `missing-probes` | low | Regular container (not init/ephemeral, not Job/CronJob) lacks a liveness or readiness probe. |
| `automount-token` | low | Pod spec does not set `automountServiceAccountToken: false`. |
| `read-only-root-fs` | low | `readOnlyRootFilesystem` is not set to true. |
| `host-port` | low | A container port sets `hostPort`. |

Pod templates are resolved for each workload kind (Deployment, StatefulSet,
DaemonSet, ReplicaSet, ReplicationController, Job, CronJob). Init and
ephemeral containers are checked for the container rules; probes are only
expected on regular containers.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m kubevet --help
```

## Usage

```console
$ kubevet deploy/
$ kubevet manifest.yaml
$ kubevet manifests/ --format json
$ kubevet deploy/ --fail-on medium
```

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` - print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable document.

A directory is scanned for `.yaml` and `.yml` files. Every YAML document in a
file is checked on its own; a document with a syntax problem is reported on
stderr and the remaining files are still scanned.

## Example

`examples/insecure.yaml` (a Deployment with host namespaces, a docker.sock
hostPath, a privileged container and a Job with a literal token),
`examples/clean.yaml` and `examples/rbac.yaml`:

```console
$ kubevet examples
HIGH insecure.yaml                host-namespace
       pod spec sets hostNetwork: true
       subject: Deployment/web
HIGH insecure.yaml                host-path-volume
       volume docker-sock mounts hostPath /var/run/docker.sock
       subject: Deployment/web
HIGH insecure.yaml                privileged-container
       container web runs privileged
       subject: Deployment/web (container web)
HIGH rbac.yaml                    rbac-wildcard
       rule 0 uses a wildcard in verbs, resources, apiGroups
       subject: ClusterRole/everything
HIGH rbac.yaml                    cluster-admin-binding
       binds the cluster-admin ClusterRole
       subject: ClusterRoleBinding/everything-binding
MED  insecure.yaml                plaintext-secret-env
       env DB_PASSWORD has a literal value; use valueFrom.secretKeyRef instead
       subject: Deployment/web (container web)
...
summary: 8 high, 6 medium, 9 low in 6 document(s) from 3 file(s)
$ echo $?
1
```

```console
$ kubevet examples/clean.yaml
kubevet: no findings in 2 document(s) from 1 file(s)
```

## Limits

kubevet reads the YAML subset described above. Anchors and aliases are kept as
plain strings, flow mappings are parsed only when they fit on one line, and
multi-line flow collections are not supported. It does not query a cluster,
resolve Helm templates or Kustomize overlays, check admission policies, or
validate manifests against the Kubernetes schema. Render templates first
(`helm template`, `kustomize build`) and point kubevet at the output.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

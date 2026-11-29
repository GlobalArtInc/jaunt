# jaunt-kube-agent

The Helm chart of the Jaunt agent for one Kubernetes cluster. One `helm install` per cluster runs one agent pod. The pod enrols with a join token, keeps its node identity in a Secret of its namespace, opens a tunnel outward to the Jaunt server and forwards `kubectl` traffic of signed-in users to the API server with impersonation headers. Nothing in the cluster listens for Jaunt: the agent opens no port, and the cluster needs no Ingress for it.

> **Risk.** The agent is as strong as the identities it may impersonate. Without `impersonation.userNames` it can act as `system:kube-controller-manager`, which can read any Secret and mint tokens for any ServiceAccount: cluster-admin in effect, for example through the ServiceAccount of your GitOps controller.
> Whoever controls the agent pod, its namespace or the Jaunt server can use that. Set `impersonation.userNames` and `impersonation.groupNames` when your roles allow it, and read [Risk](#risk).

Read [Agent in a cluster](https://github.com/GlobalArtInc/jaunt/blob/main/docs/operations.md#agent-in-a-cluster) for what the agent does at start, how it stores its state and what it refuses.

## What the chart creates

| Object | Name | Contents |
|---|---|---|
| ServiceAccount | `<release>-jaunt-kube-agent` (`jaunt-kube-agent` for a release of that name) | the agent's identity in the cluster; its token is mounted |
| Deployment | same | one replica, strategy `Recreate`, one container, no probes (see below) |
| ConfigMap | same | `agent.yaml`: SSH off, `state_dir: /var/lib/jaunt/state`, one `kubernetes` service named `cluster.name` with the labels `cluster.labels` and `api: in-cluster` |
| Secret | `jaunt-agent-state` | created empty, annotated `helm.sh/resource-policy: keep`; the agent writes its keys and certificates into it. Never run `helm upgrade --force` (Helm 3) or `--force-replace` (Helm 4): they empty it |
| Secret | `<release>-jaunt-kube-agent-join-token` | only when `joinToken.value` is set |
| Role, RoleBinding | `<release>-jaunt-kube-agent` | `get` and `update` on the Secret `jaunt-agent-state` and nothing else |
| ClusterRole, ClusterRoleBinding | same | `impersonate` on `users` (only `impersonation.userNames` when set), on `groups` (only `impersonation.groupNames` when set) and on `userextras/jaunt-session-id`; nothing else |
| NetworkPolicy | same | when `networkPolicy.enabled`: no ingress; egress only to DNS, the API server, the Jaunt server and `networkPolicy.egress.extra` |

The pod runs as uid and gid 65532 with `runAsNonRoot`, a read-only root file system, no privilege escalation, all capabilities dropped and the `RuntimeDefault` seccomp profile. It meets the PodSecurity `restricted` level. It gets no environment variables: the server URL, the pin and the cluster name are ordinary arguments, and the join token is a file.

The agent has no HTTP endpoint and listens on no port, so the chart defines no liveness or readiness probe. The process exits with status 1 when it cannot work (a refused Secret, a refused token, another replica's enrollment) and the kubelet restarts it.

## Prerequisites

- Kubernetes 1.29 or newer, `kubectl` and Helm 3 or 4, with the rights to create a ClusterRole and a ClusterRoleBinding.
- A Jaunt server that the cluster can reach over HTTPS on two host names, which may be the same: the URL users sign in at (`server`, the `--server` of the agent) and the agent endpoint (`agent_endpoint` in `jauntd.yaml`, port 8444 by default or 443 behind a TLS passthrough).
- The agent image in a registry the cluster can pull from. Build it from the repository root and push it:

  ```sh
  podman build --target agent -t registry.example.org/jaunt/jaunt-agent:0.0.0 .
  podman push registry.example.org/jaunt/jaunt-agent:0.0.0
  ```

  `image.tag` defaults to the chart's `appVersion`; set `image.tag` when your tag differs.
- The internal CA pin of the server: the `internal-ca` line that `jauntd ca init` printed. To compute it again on the control host, see [Internal CA pin](https://github.com/GlobalArtInc/jaunt/blob/main/docs/operations.md#internal-ca-pin).
- A join token for the node name `kube-<cluster.name>`.

## Names and labels

`cluster.name` is the name users see in `jaunt ls` and the name policy matches; the node is `kube-<cluster.name>`. The examples use `prod-eu`.

`cluster.labels` are the labels of the Kubernetes service, and policy selects a cluster by them and by its name:

```yaml
spec:
  members:
    groups: [developers]
  kubernetes:
    clusters: { env: [prod] }
    groups: [developers]
```

matches a cluster installed with `--set cluster.labels.env=prod`, and `clusters: { name: [prod-eu] }` matches it by name. The key `name` is therefore refused in `cluster.labels`. A label change after the enrollment waits for an administrator with `nodes.approve`, like any change of an announced service.

`nodeLabels` are NOT cluster labels: they are the labels of the node `kube-<cluster.name>` (passed as `--labels`), and `kubernetes.clusters` never looks at them. Set them only when the join token pins labels: the agent may only repeat labels the token has.

## Install

Create the namespace and make it enforce the `restricted` PodSecurity level:

```sh
kubectl create namespace jaunt
kubectl label namespace jaunt pod-security.kubernetes.io/enforce=restricted
```

On the control host, create a token that allows exactly this name and approves the cluster's Kubernetes service with its labels:

```sh
(umask 077 && sudo -u jauntd jauntd --config /etc/jaunt/jauntd.yaml join-token create --name kube-prod-eu --service 'kubernetes:prod-eu@env=prod' --uses 1 --ttl 1h > join-token.txt)
```

The `--service` value is `kubernetes:<cluster.name>@<cluster.labels>`, with the labels written exactly as in `cluster.labels` (`k=v` pairs separated by commas; nothing after the name and no `@` when `cluster.labels` is empty). Policy selects the cluster by these labels, so the token fixes them: the service is approved as soon as the agent announces it with exactly these labels, and with any other labels, or without `--service`, it waits for an administrator with `nodes.approve`. See [Services approved by the token](https://github.com/GlobalArtInc/jaunt/blob/main/docs/operations.md#services-approved-by-the-token).

Move the file to a machine with `kubectl` through your own secret channel and put it into a Secret with the key `join-token`, then delete the file:

```sh
kubectl -n jaunt create secret generic jaunt-join-token --from-file=join-token=join-token.txt
shred -u join-token.txt
```

Collect the addresses the NetworkPolicy must allow: the ClusterIP of the `kubernetes` service, the addresses of its endpoints, and the addresses of both Jaunt host names (`server` and `agent_endpoint`):

```sh
kubectl -n default get service kubernetes -o jsonpath='{.spec.clusterIP}{"\n"}'
kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}{"\n"}'
dig +short jaunt.example.org
dig +short agents.example.org
```

Install the chart from a checkout of the repository:

```sh
helm install jaunt-agent deploy/helm/jaunt-kube-agent --namespace jaunt \
  --set server=https://jaunt.example.org \
  --set caPin=sha256:<64 hex digits> \
  --set cluster.name=prod-eu \
  --set cluster.labels.env=prod \
  --set joinToken.existingSecret=jaunt-join-token \
  --set 'impersonation.groupNames={developers,sre}' \
  --set image.repository=registry.example.org/jaunt/jaunt-agent \
  --set image.tag=0.0.0 \
  --set 'networkPolicy.egress.apiServer.cidrs={10.43.0.1/32,192.0.2.10/32}' \
  --set 'networkPolicy.egress.jauntServer.cidrs={203.0.113.10/32}'
```

The command prints the risk statement and the commands to follow the agent. The pod log shows the fingerprints, `the join token was accepted` and `starting the agent`; `jauntd node list` on the control host shows `kube-prod-eu` approved by the token. Then delete the token Secret; the pod keeps starting without it, because the volume is optional and the agent reads the token only while the state Secret is empty:

```sh
kubectl -n jaunt logs deployment/jaunt-agent-jaunt-kube-agent --follow
kubectl -n jaunt delete secret jaunt-join-token
```

### A token value instead of a Secret

`joinToken.value` makes the chart create the token Secret itself. Prefer `existingSecret`. A value passes through your shell history and stays in the release: `helm get values`, `helm install --dry-run --debug` and every later `--reuse-values` bring it back, and the release history that Helm keeps in Secrets of the namespace (`sh.helm.release.v1.*`) holds it until those revisions are pruned. `--hide-secret` hides only the rendered Secret object of a dry run. After the enrollment, drop the value, which also deletes the chart's token Secret:

```sh
helm upgrade jaunt-agent deploy/helm/jaunt-kube-agent --namespace jaunt --reuse-values --set joinToken.value=
```

## Values

| Key | Default | Meaning |
|---|---|---|
| `server` | required | the https origin of the Jaunt server |
| `caPin` | required | `sha256:` and 64 hex digits, the pin of the server's internal CA root |
| `cluster.name` | required | DNS label of at most 58 characters; the node is `kube-<cluster.name>` |
| `cluster.labels` | `{}` | labels of the Kubernetes service, which policy selects the cluster by; at most 16, the key `name` is refused |
| `cluster.audit` | `mutating` | `mutating` writes an event per changing request, exec, attach, port-forward, proxy and Secret read; `all` writes every request |
| `nodeLabels` | `{}` | labels of the node `kube-<cluster.name>`, not of the cluster; at most 16, passed as `--labels` |
| `joinToken.existingSecret` | `""` | a Secret with the key `join-token` |
| `joinToken.value` | `""` | the token itself; the chart creates the Secret. Never together with `existingSecret` |
| `impersonation.userNames` | `[]` | when not empty, the only user names the agent may impersonate. Roles that map users to `{email}` cannot use it: every email would have to be listed |
| `impersonation.groupNames` | `[]` | when not empty, the only groups the agent may impersonate; `system:masters` is refused. It does not stop escalation through user names |
| `image.repository` | `registry.example.com/jaunt/jaunt-agent` | the agent image |
| `image.tag` | `""` | the image tag or `sha256:` digest; empty means the chart's `appVersion` |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | `[{name: ...}]` |
| `resources` | requests 50m CPU and 64Mi, limit 512Mi | the recordings buffer up to 256 MiB in memory by default |
| `networkPolicy.enabled` | `true` | |
| `networkPolicy.egress.dns` | namespace `kube-system`, pods `k8s-app: kube-dns` | UDP and TCP 53 |
| `networkPolicy.egress.apiServer.cidrs` | `[]`, required while the policy is on | the API server addresses |
| `networkPolicy.egress.apiServer.ports` | `[443, 6443]` | |
| `networkPolicy.egress.jauntServer.cidrs` | `[]`, required while the policy is on unless `extra` is set | the addresses of the Jaunt server and the agent endpoint |
| `networkPolicy.egress.jauntServer.ports` | `[443, 8444]` | |
| `networkPolicy.egress.extra` | `[]` | further egress rules, each with `to` and optional `ports` |

The values are checked against `values.schema.json`: an unknown key, a missing required value, a malformed pin, URL, label or CIDR, `system:masters` in `groupNames`, and both token values at once are refused before anything is rendered.

## NetworkPolicy

The policy is best effort, and its addresses are yours to keep right:

- Most network plugins apply the policy after the service address has been translated, so they see the endpoint address and port of the API server (often 6443), not the ClusterIP and 443. That is why both addresses and both ports are listed. Cilium may need a rule with `toEntities: kube-apiserver` instead; write it as your own CiliumNetworkPolicy and set `networkPolicy.enabled=false`, or keep the ClusterIP and endpoint addresses.
- On managed clusters the API server endpoints and the addresses behind the Jaunt host names can change. Keep `apiServer.cidrs` and `jauntServer.cidrs` current, or use a wider CIDR (the provider's control-plane range, your Jaunt network).
- NodeLocal DNSCache runs on the host network, so a pod selector does not match it. Allow its link-local address with an `extra` rule:

  ```yaml
  networkPolicy:
    egress:
      extra:
        - to:
            - ipBlock: { cidr: 169.254.20.10/32 }
          ports:
            - { protocol: UDP, port: 53 }
            - { protocol: TCP, port: 53 }
  ```

The agent and its enrollment client use no HTTP proxy, so a proxy rule does not help.

## Upgrade

```sh
helm upgrade jaunt-agent deploy/helm/jaunt-kube-agent --namespace jaunt --reuse-values --set image.tag=<new tag>
```

The pod is replaced, never doubled (`Recreate`). The state Secret keeps the data the agent wrote: Helm merges its empty manifest with the live object and leaves the keys alone. `e2e/kube/test-chart-install.sh` checks this for `upgrade`, `rollback` and `install` after `uninstall`; by hand it was also seen with Helm 3.20 and with Helm 4.3 client-side apply.

Never pass `--force` (Helm 3) or `--force-replace` (Helm 4). They replace every object with its manifest, and the manifest of the state Secret is empty: the node loses its identity and comes back only with a replace token (see below).

## Changing the configuration

The agent reads `agent.yaml` from the ConfigMap only when the pod starts. `helm upgrade` with changed values (`cluster.labels`, `cluster.audit`, ...) replaces the pod by itself: the Deployment carries the checksum of the rendered ConfigMap in the annotation `checksum/config`. After you edit the ConfigMap by hand, restart the pod:

```sh
kubectl -n jaunt rollout restart deployment/jaunt-agent-jaunt-kube-agent
```

The agent does not watch the mounted file. kubelet updates a ConfigMap volume by swapping its `..data` link, and following those swaps safely, without ever reading a mix of two versions, is not built. Prefer changing the values: the chart owns the ConfigMap, and the next `helm upgrade` can overwrite a hand edit.

## Uninstall

```sh
helm uninstall jaunt-agent --namespace jaunt
```

The state Secret `jaunt-agent-state` stays on purpose, so that a new install with the same release name and namespace picks the same node identity up again. The Secret carries the release name in the annotation `meta.helm.sh/release-name`, and Helm refuses to adopt it into a release of another name. To install under another name, hand the Secret over first:

```sh
kubectl -n jaunt annotate secret jaunt-agent-state meta.helm.sh/release-name=<new release name> --overwrite
```

To retire the cluster, delete the Secret deliberately and remove the node on the control host:

```sh
kubectl -n jaunt delete secret jaunt-agent-state
sudo -u jauntd jauntd --config /etc/jaunt/jauntd.yaml node rm kube-prod-eu
```

## After losing the state Secret

When the Secret was deleted or emptied, or holds an enrollment the agent refuses, the server still has the node and the agent cannot prove it is that node. It enrols again only with a token created with `--allow-replace` for that name.

Make the Secret empty. When it was deleted, create it again:

```sh
kubectl -n jaunt create secret generic jaunt-agent-state
```

When the agent refuses its content, remove the data instead:

```sh
kubectl -n jaunt patch secret jaunt-agent-state --type=json -p='[{"op": "remove", "path": "/data"}]'
```

Then put a replace token into the token Secret and restart the pod:

```sh
(umask 077 && sudo -u jauntd jauntd --config /etc/jaunt/jauntd.yaml join-token create --name kube-prod-eu --allow-replace --service 'kubernetes:prod-eu@env=prod' --uses 1 --ttl 30m > join-token.txt)
kubectl -n jaunt create secret generic jaunt-join-token --from-file=join-token=join-token.txt
shred -u join-token.txt
kubectl -n jaunt rollout restart deployment/jaunt-agent-jaunt-kube-agent
```

A Secret created by hand lacks the chart's labels and the `keep` annotation, so a `helm uninstall` would delete it. Run `helm upgrade jaunt-agent deploy/helm/jaunt-kube-agent --namespace jaunt --reuse-values` once afterwards: it puts them back and leaves the data alone (checked by `e2e/kube/test-chart-install.sh`). Read the note in [Replacing an existing node](https://github.com/GlobalArtInc/jaunt/blob/main/docs/operations.md#replacing-an-existing-node) before you create a replace token.

## Risk

The agent is as strong as the identities it may impersonate. Whoever controls the agent pod, its image, its namespace or its ServiceAccount token can act as those identities, and so can a compromised Jaunt server, by asking the agent for them. This is the main residual risk of Jaunt in a cluster:

- With `impersonation.userNames` empty the agent may impersonate any user name. It can act as `system:kube-controller-manager`, which can read any Secret and mint tokens for any ServiceAccount: cluster-admin in effect, for example through the ServiceAccount of your GitOps controller. `groupNames` does not stop this.
- With `impersonation.groupNames` empty the agent may impersonate `system:masters`, which is cluster-admin without any binding.
- Both lists set bound the agent to the listed identities. That works when your Jaunt roles map users and groups to fixed Kubernetes names; a role that maps to `{email}` needs `userNames` empty.
- Run the agent in its own namespace. Give nobody else `create` on pods, `get` on Secrets, `create` on `serviceaccounts/token` or `update` on the Deployment in that namespace: each of them lets a person act as the agent.
- `get` on the Secret `jaunt-agent-state` gives the node's private keys; `update` on it lets someone swap the agent's enrollment. Keep both to the agent and to cluster administrators, and encrypt Secrets at rest in etcd.
- The NetworkPolicy keeps a compromised agent from reaching anything but DNS, the API server and the Jaunt server; it does not limit what the agent can do through the API server.

What the agent itself may do with its own ServiceAccount is exactly `get` and `update` of its state Secret plus the impersonation above: it cannot list or read other Secrets and cannot change its own Deployment, except by impersonating a user who can.

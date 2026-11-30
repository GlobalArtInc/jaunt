# End-to-end stand

Runs the real product the way an operator would: the `jauntd` binary (control and gate in one process), two nodes
with a real `sshd` and a real `jaunt-agent`, a fake identity provider, the `jaunt` CLI and the stock OpenSSH client.
Every scenario asserts what a user can see and what the audit trail records.

    just e2e                 # debian:13 and rockylinux:9 as the node images
    just e2e debian:13       # one image
    just e2e-rotation        # the CA rotation scenarios on debian:13, about 15 minutes
    just e2e-systemd         # account creation on a node with systemd as PID 1, debian:13 and rockylinux:9
    just e2e-kube            # the Kubernetes scenarios against a k3s stand on debian:13, 5 to 6 minutes (more when images or binaries are cold)
    just e2e-db              # the PostgreSQL scenarios against a postgres:17 container on debian:13, 6 to 7 minutes (the images and binaries cached)
    just e2e-down            # remove the containers, the network and the volume of an aborted run

`CONTAINER_ENGINE` selects the engine (`podman` by default, `docker` on CI). `E2E_PROJECT` (default `jaunt-e2e`) is the
prefix of every container, network, volume and image tag of a run and of the run directory, so two runs (two worktrees,
or a local run next to CI) do not touch each other; `just e2e-down` takes the same variable. The published ports of
`just e2e-web` (18443, 18444) are fixed, so run only one browser run at a time. `E2E_TRANSFER_MIB` sets the size of the
files moved by scp and rsync (256 by default). `python3 e2e/run.py --help` lists `--keep`, `--only`, `--list`,
`--skip-build`, `--web`, `--rotation`, `--systemd`, `--kube` and `--db`.

`E2E_PODMAN_CONNECTION` names a podman connection (`podman system connection list`) that the whole run uses; it sets
`CONTAINER_CONNECTION` for the run and everything it starts. Unset, the default connection is used, as before. The
Kubernetes run needs it on a Mac, where the default connection is rootless and k3s needs a rootful engine that shares the
containers' network: `E2E_PODMAN_CONNECTION=podman-machine-default-root just e2e-kube`. Docker on a Linux runner is rootful and
needs nothing.

## How it works

`just e2e` builds the Linux binaries with `scripts/linux-build.sh`, the same mechanism as `just ssh-containers`
(`target/installer-linux/release`), builds one image per node base from `e2e/container/Containerfile` and then starts:

| container | role |
|---|---|
| `jaunt-e2e-idp` | `jaunt-fake-idp` (crates/jaunt-fake-idp, a dev-only crate that is never shipped) |
| `jaunt-e2e-edge-web`, `jaunt-e2e-edge-idp` | TLS terminators (`socat`) for `https://jaunt.e2e.test` and `https://idp.e2e.test` |
| `jaunt-e2e-jauntd` | `jauntd run` as uid 65532: control, agents' listener and the SSH gate |
| `jaunt-e2e-client` | OpenSSH client, `jaunt` CLI, users `alice`, `bob`, `carol`, each with an ssh-agent |
| `jaunt-e2e-node-a`, `jaunt-e2e-node-b` | `sshd`, `jaunt-agent` as the unprivileged user `jaunt`, login `deploy` |

The TLS certificates are made by `e2e/container/mkcerts.sh` for every run and never leave `target/e2e/run`; the CA key
is deleted right after signing. The Linux binaries are built as the invoking user (`--user`, with `CARGO_HOME` in `target/cargo-home`) on rootful docker,
so `target/` stays writable for the host scripts; podman and rootless docker map the container root to the user already.
The `jaunt` CLI and `jaunt-agent enrol` trust only the WebPKI roots, so on the client
and on the nodes a loopback `socat` forwards `127.0.0.1` to the plain control port, which both accept for loopback.

The people are `alice` (role `ops`, both nodes, forwarding on, `recordInput` off), `bob` (role `limited`, `node-a` only,
no forwarding), `carol` (no role), `dave` (role `audited`, both nodes, `recordInput` on), `admin` (role `admins`, the web
console and the admin API with every permission) and `viewer` (role `session-viewers`, only `sessions.read`, for the
refusals of the recording endpoints) and `operator` (role `terminal-admins`: `nodes.approve`, `sessions.read`, `sessions.terminate`, `audit.read` and the login `deploy` on both nodes, for the terminal workspace run). The policy files are in
`e2e/fixtures/policy`, the identities of the fake IdP in `e2e/fixtures/idp-users.json`. The `browser` step of a login
is `curl` following the redirects with a cookie jar; the fake IdP completes `authorize` at once for the `login_hint`
that the script appends, and remembers the user in a cookie, so a later sign-in without a hint (`jaunt ensure`, run by
`ssh`) succeeds as long as the IdP session lives.

## Recording scenarios

`scenarios/recording.py` drives interactive sessions through a pseudo-terminal (`stand/interactive.py`) and checks what
the server stored: the strict asciicast v2 reader (`stand/cast.py`), the manifest, `jauntd recordings verify`, the
permissions of the two endpoints, the input rule both ways with a unique secret typed with echo off, metadata-only
recordings (exec without a PTY, scp, sftp), hostile escape sequences and the `recording.viewed` rule.
`scenarios/recording_faults.py` cuts the network of `node-a` (`network disconnect`) for `OUTAGE_SECS` in the middle of a long output,
floods three sessions into an agent that is limited to 1 MiB of recording memory, and turns `recordings.dir` off and on.
The helpers that fetch a cast byte for byte (`engine cp` out of the client, never through a text pipe), find the stored
files in the jauntd volume and read the logs are in `stand/recordings.py`.

Policy confirmed for these scenarios: `ssh -t host bash` (an exec with a PTY) is recorded as a cast, so it cannot be used
to escape recording; an exec without a PTY, scp and sftp leave a metadata-only recording.

### What the recording scenarios cannot prove

- A header-less incomplete cast is never produced here: the overflow step waits until every session shows `receiving`
  (its first chunk, with the cast header, is on the server) before the flood. Without that wait the header chunk can be
  dropped under the memory budget and the stored file has no header; the stand does not pin that product finding.
- The 10-minute pause of the agent after the server answered 404 is observed (a note in the step), not asserted.
- The 24 hour retry cap and the per-session queue cap are not reachable end to end: a single flood is held at about 1 MiB
  by the SSH channel window and never reaches the queue limit. Only the agent-wide memory budget shared by several
  sessions trips, which is why the step floods three sessions at once.
- Persistence of queued recordings across an agent restart is not covered: the agent is restarted between steps, never
  with a recording still waiting for upload.
- Docker, the engine of the CI job, was never run locally for these scenarios (podman only); the semantics of
  `network disconnect` and `network connect --alias` differ between the engines, which is why the outage is verified.

### The network outage

`OUTAGE_SECS` is `TUNNEL_KEEPALIVE_INTERVAL_SECS` (20, `Keepalive::default` in `crates/jaunt-tunnel/src/options.rs`) plus
`TUNNEL_KEEPALIVE_TIMEOUT_SECS` (10) plus `DETECTION_MARGIN_SECS` (30): 60 s. The ping is sent 20 s after the last
answer and waits 10 s, so the gate drops a silent tunnel up to 30 s after the cut, and an outage shorter than that can
leave the established TCP connection unharmed, so no break would happen at all.
After every outage `require_tunnel_break` reads the audit trail from a marker taken just before the cut and fails with
`the tunnel did not break on this engine` unless `agent.disconnected` with the tunnel ALPN appears for the node, then
waits for the matching `agent.connected`. A client session that outlives a verified break is a note, not a failure: the
property under test is that the recording completes whole and matches what the client saw.

## Account creation scenarios

`scenarios/host_users.py` (with the helpers in `host_users_kit.py`) proves account creation at first login on both nodes of the stand with the real stack: real `sshd`, the real agent, the real `jaunt-host-users` binary, real `useradd`. The node containers have no systemd as PID 1, so the helper is started by `systemd-socket-activate --accept --inetd` from the systemd package: that gives the helper what the unit gives it, a fresh process for each connection with the connected socket as standard input, so `SO_PEERCRED` shows the real client (a `socat` pair would not). The socket is `root:jaunt 0660` in `/run/jaunt`, the helper log is `/var/log/jaunt-host-users.log` (standard error of the helper, `<6>INFO ...` lines, plus the launcher's `Communication attempt` line for each connection, which the scenarios count as contacts). The node is set up with the real `jaunt-agent install --create-accounts --no-service` from `/opt/jaunt/bin`, where both binaries belong to root, and the section is then edited the way an operator would. Run it with the scenarios it builds on:

    python3 e2e/run.py debian:13 --only enrol --only logins --only host_users

What it checks, in order: the installer output and the written units; the socket owner and mode; creation off (the default) refuses with the generic denial and never contacts the helper; creation on, with the agent probing the helper once per tunnel connection; the first login and the second login with `UsePAM yes` on `node-a` and `UsePAM no` on `node-b`, with the uid in range, the home mode, `jaunt-host-users list`, the helper journal, the agent audit and the control audit; refusals by the node rules (reserved name, name rule) that never reach the helper; refusals by the helper (group collision, existing home, full quota, no free uid, the sixth creation within a minute), each with its reference found in the agent log and the helper journal, and the repeat within 60 seconds that does not call the helper again; eight parallel first logins of one name; an agent restarted while `useradd` is held by a wrapper; `AllowUsers` blocking a created account with the installer's warning and the section surviving a reinstall; a semantic error in the section (creation off with a warning) and an unknown key (the agent stops at load). The wrapper scripts replace `/usr/sbin/useradd` for the time of one step and are put back in a `finally`.

The reference is checked in the three places: the agent audit lines `agent.host_user.*` (JSON in `/tmp/agent*.log`), the helper journal line with the same `ref=`, and the control audit events `host_user.*` (found by `type=host_user.` and the `ref` field; the audit API has no `ref` filter). The agent announces `creates_accounts` to the control plane; after a restart the flag can appear only on the next announcement a minute later, so the steps that need it wait up to 90 seconds and note a wait longer than 15 seconds.

`just e2e-web` adds one step after the console run: `web-tests/e2e/accounts.mjs` (Chromium, 380 and 1440 px, user `erin` of the role `onboarding`, the admin for the resource rows) checks the marker "Creates accounts" on the resource row and the picker of `node-a` and not on `node-b`, the creating banner (a wrapper delays `useradd` by 3 seconds so that it can be seen), the created banner with the home directory, that nothing of the console is written into the terminal area, and the refusal banners with their reference for a reserved name, a group collision and a node that does not create accounts. `e2e/scenarios/host_users_web.py` then checks each reference and session against the agent log, the helper journal and the control audit (`host_user.*`, `terminal.denied`).

`just e2e-web` then adds `web-tests/e2e/workspace.mjs` (Chromium, 380 and 1440 px, the jauntd of the stand runs with `web_terminal.idle_timeout_secs: 180`). `operator` pins `node-b` with the toggle in its row of the Resources list, sees the pin survive a reload with the list order unchanged and sees it first in quick open, opens `deploy@node-a` through quick open and checks the connection steps, the `progress` and `ready` frame order, the ready header (session id, latency number after the first pong, recording state) and the `ready.recording` value, opens a second tab and switches with Ctrl+Alt+PageUp and PageDown, closes a live tab through its confirmation (Keep open first), finds the recent pairs (from the recent route and the "Last used" mark in the Connect menu, which also opens one), fills the user's limit of 4, opens a fifth terminal from a second browser context and reads the refusal with its numbers and its `D-XXXXXXXX` reference, checks the same refusal as raw HTTP, then on the Sessions page checks the Origin column and both Origin filters and terminates a live terminal with the confirmation, and finds the terminated state in the terminal tab. `dave` leaves one terminal idle in a third context: the warning arrives about 60 s later, Keep open sends one `active` frame and clears it, and some `pong` carries `node_ms`. `e2e/scenarios/terminal_web.py` then checks the audit: `terminal.closed` with reason `client_closed` for each closed tab, `GET /v1/admin/audit?ref=` for each reference (one `terminal.denied` with reason `limit`), `session.terminated` with its reason and `terminal.closed` with reason `terminated`, and the origin `web` and end reason `terminated` on the session detail.

### The systemd stand

`python3 e2e/run.py --systemd debian:13 rockylinux:9` (`just e2e-systemd`) starts one node whose PID 1 is systemd (`--systemd=always`, as in `scripts/test-quickstart.sh`) and runs `scenarios/host_users_systemd.py`: the installer enables the units for real; the socket is activated by the agent's probe; one probe and one `failed` helper instance per tunnel connection, collected at once (`CollectMode=inactive-or-failed`), so `systemctl --failed` stays empty; failed requests leave nothing behind; a user outside the group `jaunt` cannot open the socket; the first login creates the account under the helper unit (a wrapper around `useradd` dumps what the sandbox looks like: `NoNewPrivs`, the seccomp filter, the capability bounding set `0x1b`, a read-only `/usr`, an empty private `/tmp`, and the network namespace where the container allows it) and fills the home from `/etc/skel`; `systemd-analyze security` scores of the helper and the agent unit are printed as notes; with `passwd: files sss` and an `sssd.conf` the agent does not announce the capability and the helper answers `disabled`; and with `allow_with_directory: true` the `sss_cache` result under `ProtectSystem=strict` is printed. Podman only: the `--systemd=always` flag does not exist in docker, so CI does not run this stand.

Known limit: systemd inside a podman container cannot create a network namespace, so `PrivateNetwork=yes` is ignored on Debian 13 in this stand (the journal says so and the step notes it); it is enforced on Rocky Linux 9, where the step proves it. SELinux is off in containers, so the labels of the home directories are not checked.

## Services

`jauntd` runs with `services.domain: svc.e2e.test`, so the agents' port (8444) is also the services entry: the gate
holds a certificate for that name from the internal authority, and `GET /v2/client/config` names `jaunt-svc/1` and the
pinned internal root. `svc.e2e.test` is a network alias of the `jauntd` container (no hosts file, no real DNS), the CLI
in the `client` container resolves it through the engine, and `jaunt login` stores the root in `services.json`; the CLI
trusts nothing else. `client_transport` is therefore `tls`, and the SSH scenarios reach the gate through the same entry
(`jaunt proxy ssh` on port 8444). The rotation (`just e2e-rotation`) and systemd (`just e2e-systemd`) stands have no `services.domain` (`Stand(services_entry=False)`), so they keep the plain SSH transport to port 2222 and cover it end to end. No port of this entry is published to the host: `just e2e` publishes nothing, and
`just e2e-web` publishes only the two TLS edges (18443, 18444).

The generic helpers are in `stand/services.py`: `add_services(stand, node, [...])` declares services in the agent
config of a node and restarts the agent (`restore_agent` puts the original file back), `wait_service`, `approve` and
`remove` work through the admin API as the `admin` person, `start_target` runs a plain HTTP server on a node,
`start_proxy(stand, user, ["tcp", name])` runs `jaunt proxy ...` in the client and returns a handle with `stop()`,
`events_since` and `wait_events` read audit events of a type, and `put_policy` and `drop_policy` add and remove a policy
file of the running server and wait for the reload. The `ops` role (alice) reaches the TCP service `web` labelled
`env=stand`; bob and carol reach nothing.

`scenarios/tcp_service.py` runs the TCP case: a Python HTTP server on `node-a` (`127.0.0.1:8080`, a 1 MiB file with a
known pattern and a marker file), the service announced as pending and approved, `jaunt ls --kind tcp` for alice and
bob, downloads through `jaunt proxy tcp web` compared byte for byte, parallel connections, the refusal of bob, a held
session ended by closing the proxy, a policy deny and its removal, and a stopped target (`upstream_error`). It also
checks that neither the audit trail nor the logs hold the marker, that no session event (`tcp.session.*`,
`session.service.*`, `gate.svc.stream`, `authz.service.deny`) and no log line other than the service approval events
holds `127.0.0.1:8080`, and that `service.approved` does carry the approved address. Run it alone with
`python3 e2e/run.py --skip-build --only tcp_service debian:13`: the `enrol` and `logins` scenarios it needs run first
(`PREREQUISITES` in `scenarios/__init__.py`).

The scenario does not restart the agent after the approval: it polls through the proxy, up to 150 s, until the agent has read the approval (about once a minute) and obtained the certificate of the service, and prints the measured time as a note. Only a step that needs another agent configuration restarts the agent (`services.add_services` and `services.restore_agent`).

## Kubernetes

`just e2e-kube` (`python3 e2e/run.py --kube debian:13`, also written `--only kube`) runs `enrol`, `logins` and then `scenarios/kube.py` (with `kube_kit.py`,
`kube_exec.py`, `kube_pin.py`, `kube_flow.py`, `kube_streams.py`, `kube_edge.py` and, for the console's pod terminal, `kube_web.py`, `kube_web_kit.py`, `kube_web_term.py`,
`kube_web_refuse.py`, `kube_web_ops.py` and `kube_web_off.py`): real `kubectl` through the gate and the
agent of a chart installed in a real k3s. It needs a rootful engine that also runs the e2e containers (see
`E2E_PODMAN_CONNECTION` above), `helm` and `curl` in `PATH`, and 5 to 6 minutes after the images and the Linux binaries are cached (a cold build, the k3s image and the base images come on top). The scenario is
not in `SCENARIOS`: `just e2e` does not run it, and CI runs it in its own job `e2e-kube`.

How the stand reaches everything:

| piece | how |
|---|---|
| k3s | `scripts/kube-stand.sh up` with `KUBE_STAND_PROJECT=<E2E_PROJECT>-kube`, then `network connect` of its container to the e2e network. `just e2e-down` removes it |
| pods to jauntd | after the chart is installed the stand adds `hostAliases` for `agents.e2e.test` (the address of the `jauntd` container) to the agent Deployment with `kubectl patch`, and checks with `getent hosts` in the pod. CoreDNS is left alone: joining the k3s container to the network makes docker rewrite its `/etc/resolv.conf` to the embedded `127.0.0.11`, and a CoreDNS pod started after that forwards to itself and exits on the `loop` plugin (reproduced; it is what failed the first hosted run). The chart has no value for host aliases, so the patch is the stand's, not the chart's |
| kubectl to the gate | the kubeconfig written by `jaunt kube login` has no port, so `kubectl` dials `stand.kube.svc.e2e.test:443`, while the services entry listens on 8444 as an unprivileged user. The container `edge-kube` has that name as its alias and relays port 443 to `jauntd:8444` byte for byte (TLS stays end to end, the gate reads the SNI) |
| kubectl | `v1.35.10` (the cluster's version) and `v1.29.15` (SPDY exec), downloaded by `scripts/kube-stand.sh kubectl VERSION OS/ARCH` and checked against the sums pinned in `scripts/kube-stand-kubectl.sha256` and copied into the client as `kubectl` and `kubectl-1.29`; the host copy of the first one drives the cluster-admin steps |
| agent image | `e2e/kube/agent.Containerfile`: the stage `agent` of the repository `Dockerfile` (`debian:13-slim`, uid 65532) around the `jaunt-agent` that `just e2e` already built, so the agent is not compiled twice. Imported with `ctr images import` and used with `pullPolicy: Never` |
| chart | `helm install` of `deploy/helm/jaunt-kube-agent` into a namespace that enforces PodSecurity `restricted`, `cluster.audit=all`, `impersonation.userNames` and `groupNames` bounded to the three people and three groups of the scenario, `networkPolicy` on with the addresses of the API server and of `jauntd` |
| people | alice (`ops`: groups `e2e-viewers`, `e2e-operators`, `recordInput` off), dave (groups the same, `recordInput` on), carol (group `e2e-carol`), bob has no role. The roles are written to `e2e-kube.yaml` in the policy directory by the scenario and removed at its end; RBAC in the cluster: `e2e-viewers` list pods and nodes, `e2e-operators` read pods, exec, attach and port-forward in the namespace `e2e` and read nothing else, `e2e-carol` reads pods of `carol-only` |

The agent is **not enrolled by the pod**. The agent enrols with `reqwest` and the built-in public roots only, and the web origin
of this stand has a certificate of a throw-away CA, so a pod cannot complete the TLS handshake of its own enrolment, and there is no
setting for an extra root. The stand therefore runs the real `jaunt-agent enroll --token-file` with a join token created with
`--service kubernetes:stand@env=stand` on `node-a` (over the loopback relay the node containers use), copies the six state
files into the Secret `jaunt-agent-state` (labelled and annotated so that Helm adopts it), and installs the chart. The pod starts
from that Secret, connects its tunnel, announces the service, and the token approves it. The enrolment of an agent **inside the
pod** through TLS, from a join token, is the part of the path this run does not cover.

The NetworkPolicy of the chart is enforced by k3s (it ships a network policy controller): a step checks that the agent pod reaches
`jauntd` on 8444 and cannot reach 8443.

What the scenario checks, in order (every step asserts what the user sees and what the audit trail records):

1. alice lists pods and nodes; a verb outside her groups is refused by the API server, not by Jaunt (`Forbidden` for
   `alice@e2e.test`); `kubectl auth whoami` shows her mapped groups and the Jaunt session id as an extra; `kube.session.start` and
   `kube.request` carry verb, resource and status and nothing else (no body, no token, no impersonation header).
2. dave opens `logs -f` and `get -w` on a quiet pod and keeps them idle while the next steps run; they are checked after 95 s.
3. bob (no role) gets a closed connection and `authz.service.deny`, no `kube.*` event; carol sees only her own RBAC and her own group.
4. A deny rule for the cluster closes the connection at the gate (`authz.service.deny`, reason `denied_by_rule`) and lifting it
   works at once; a deny of one Kubernetes group takes it out of the impersonation and the API server answers 403 for exec.
5. `kubectl exec -it` (WebSocket) as alice and dave: interactive, recorded as a cast that verifies with `jauntd recordings
   verify`, input in the cast only for dave (`recordInput`), a line typed with echo off is in no output, `kube.exec.end` has no
   `recording_incomplete`; an exec without a terminal leaves a metadata-only recording.
6. Receiver pinning, below. 64 KiB piped into `exec -i` and pasted through a terminal arrive intact and equal the cast; 4.5 MiB at
   line speed (more than the 4 MiB recorder lane holds) also arrives and is recorded whole.
7. `kubectl` 1.29 (SPDY) exec is refused with 403 while `recordExec` is on, and works, audited, with it off.
8. `port-forward` by WebSocket, by SPDY with the new `kubectl` and by 1.29: works, the session end carries the bytes, refused while
   a deny takes the group away.
9. The idle `logs -f` and `get -w` of step 2 are still open after 95 s and deliver what is written later.
10. Revoking carol (`jauntd revoke user`) ends her open watch (measured below), new requests fail, lifting it and a new sign-in
    restore access.
11. SNI of a cluster that does not exist (`gate.kube.stream` `unknown_cluster`), a Host that differs from the SNI (421), no client
    certificate (the client sees a TLS failure and no HTTP byte; the agent logs `kube.tls.refused` with reason `no_certificate`; the gate's `gate.kube.stream` counts only the agent's handshake flight).
12. The agent pod is deleted: same node identity in the Secret, no new enrolment, the cluster answers again (measured below).
13. Before the agent pod is deleted: the markers typed during the run (the hidden lines of alice and dave and the token of the
    pinning step) are first found where they must be (the cast of dave, the cast of the pinning exec), and then are in none of the
    audit trail, the jauntd log, the whole log of the agent pod and the edge log, which must hold `kube.exec.end` (the agent log: `recording_stored`) to count as scanned;
    the same for the service account token read from the agent pod, the impersonation headers and the secret patterns. A sweep of
    ERROR lines in the jauntd log and the agent log follows. The pod is deleted only after this check.

### The console's pod terminal

`kube_web.py` and its helper files run right after the interactive `kubectl exec` (while the two quiet streams of dave are open), and `kube_web_off.py` runs
last. They drive the console the way a browser does, through the edge on 443, against the real gate, the real agent in the pod and the real API server of k3s.
The people sign in with `stand.web_login` (alice twice, so a ticket of another web session of the same user exists; bob, carol and dave once).

The client is `stand/webws.py`, on the Python standard library only, copied into the `client` container by `stand/webdrive.py` and started once per signed-in
session. It reads the cookie jar that `web_login` wrote, sends the CSRF header on `POST`, opens the terminal WebSocket over TLS with an `Origin` and the
subprotocols `jaunt-terminal.v1, jaunt-ticket.<ticket>`, sends masked frames, answers pings, sends and receives the close handshake, and prints every message and
every close as a JSON line the moment it arrives. The host side stamps each line with its own monotonic clock, which is how the revocation time is measured.
The class `http.web_terminal` gives one address 30 requests at once and 30 a minute for everything under `/v1/web/kube`, and every browser of the stand shares the
address of the TLS edge; when the console answers 429 with `Retry-After` the client waits that long and tries again (three times at most), and the hygiene step
prints how often and how long, and fails above 20 waits or 40 s in all (runs on the Mac needed 5 to 11 waits and 9.5 to 21.5 s). A 429 without `Retry-After` (the `limit` of open terminals) is never retried.

What the steps check, each with what the user sees and what the audit trail records:

1. `GET /v1/web/kube/clusters`: alice and dave see the cluster with its labels, `connected: true`, their Kubernetes user and `recording` (`output` for alice,
   `full` for dave, because only dave's role has `recordInput`), carol sees hers, bob sees `[]`, no session is a 401, and an audit step shows that the calls
   connected nothing (no `cert.x509.issued` with `origin: web`, no `kube.session.start`) while the listing of namespaces right after did.
2. `POST namespaces`: alice gets the sorted namespaces and `exec_supported: true`, with exactly one new `cert.x509.issued` with `origin: web`; carol, whose RBAC has
   no `list namespaces`, gets `namespaces: null`. An unknown cluster and a cluster bob has no role for, and a Kubernetes user the policy does not give, are all
   403 `denied` of the same shape and length, with a `terminal.kube.denied` event (`phase: list`) found by its `ref`, and with no certificate and no
   session for them (the control is a successful listing of carol made in the same step, which does show one certificate and one session).
3. `POST pods`: pods and containers with `running`; a pod with two containers; the answer holds only `name` and `containers` and none of the markers. The pod
   `webenv` carries a unique marker in its `env` and another in its annotations; the setup step reads both with the cluster-admin `kubectl` (the positive
   control) and the final step finds neither in any answer, message or terminal output the client saw, the audit trail, the jauntd log or the agent log.
4. The terminal, for alice (`recordInput` off) and dave (`recordInput` on): ticket (43 characters, 30 s), WebSocket, `progress node`, `progress shell`, `ready`
   with a `k-` session and `recording`; `echo <marker>-$((6*7))` comes back as `<marker>-42` (the arithmetic tells the echo of the terminal from the output);
   `stty size` shows the size of the connect request and then the size after a resize; a line typed with echo off is read by the shell and is in no output;
   `exit 3` gives `exit{status: 3}` and the close 1000. Then in the audit trail: `terminal.kube.opened` and `terminal.kube.closed` (reason `exit`, status 3, bytes)
   of that session, the `cert.x509.issued` of the same serial, `kube.session.start` and `end`, the parent row with `origin = web`, the child `kx-` session
   from `GET /v1/admin/sessions` with `parent_session_id` equal to `ready.session_id` and `origin = web`, its `kube.exec.start` and `end` (status 3, tty,
   `recording_incomplete` absent), and the recording the agent made: it verifies with `jauntd recordings verify`, has the output and the two resizes
   (`100x30`, `120x40`), and has input only for dave. A ticket presented a second time right after `ready`, well inside its 30 s, is 403 `denied` with the audit
   reason `ticket_unknown`.
5. Refusals: a foreign `Origin` and a missing one are 403 `forbidden` before any upgrade and write no denial (the control is the one denial that follows, from a
   ticket nobody issued), and the same ticket then opens a terminal in the one-container pod `webenv` with no container name; a ticket of another web session is 403 `denied` with `ticket_foreign` and works for the session that minted it; in the
   namespace where alice has no `pods/exec` the terminal ends with `cluster_denied` and 1008, a pod that does not exist with `not_found` and 1008, and the
   audit trail has the reason, the pod and the `k-` session of each (cluster-admin `kubectl auth can-i` first confirms that alice may not exec in the one
   namespace and may in the other, so the 403 is RBAC and not the agent's own refusal); a pod with two containers and none named ends with `exec_failed` and 1011, and the same
   pod works with `b` named.
6. Revocation: alice and dave have a terminal each and both answer; the admin API revokes alice; her terminal gets `error revoked` and the close 4001 (the
   measured time is printed on the step line and is far inside the 10 s bound, the design figure is 5 s), dave's terminal answers afterwards, a ticket of alice is
   401, the audit trail has `revoke.created` and `terminal.kube.closed` with reason `revoked` for alice only. The revocation is lifted and alice signs in again.
7. Limits: dave opens three terminals, takes a ticket, opens the fourth; the fifth ticket is 429 `limit` with `open: 4, max: 4`, the ticket taken before is
   accepted at connect and ends with `error limit` and 1008, both denials are in the audit trail with the reason `limit`, and closing one terminal frees a place (polled
   for up to 30 s, because the place is released at the very end of the bridge, after the audit event).
   The stand has no SSH web terminal step, so all four are Kubernetes terminals; the shared count with SSH terminals is covered by the unit tests only.
8. Hygiene: every `k-` session and every child session is in the audit trail, the jauntd log and the agent log (each source is proven to hold them before it
   counts as clean), the typed markers are in the casts, and then no typed marker, hidden line, ticket, cookie, CSRF token, env or annotation marker, secret
   pattern, `Impersonate-*` header or `jaunt-ticket.` is in the audit trail, the jauntd log or the agent log, and no cookie or CSRF value is in any answer.
9. The last step of the whole run: `web_terminal.kube: false` and a restart of `jauntd`; all five routes (clusters, namespaces, pods, ticket, terminal) answer 404 to a
   signed-in user, after answering 200 (the terminal 403 for a ticket nobody issued) before; then the key is removed and `jauntd` restarts again.

Measured under rootful podman on a Mac: the web part (steps 1 to 8) takes 75 to 90 seconds, the last step 8 to 12 seconds, and the terminal of alice closed 0.3 to 0.5 s after
the revocation call started (the design bound is 5 s, the step fails above 10 s).

The 404 answers are checked to be the documented `{"error":"not_found"}`, and the same web session still answers `GET /v1/web/session` with 200 while the feature is off, so
the 404 is the feature switch and not a dead server. What the run cannot show is the contract without a session: a ticket request without a cookie answers 401 even
when the feature is off (the session check comes first), and the plain `--web` stand has no cluster, so it cannot show the 404 of the listing routes either.

The last step is last because of the restart. Under podman `jauntd` gets another address when its container restarts, and the agent pod keeps the old one in its
`hostAliases` and in its NetworkPolicy, so the tunnel does not come back; after the second restart only what does not need the agent is checked exactly
(clusters 200, ticket 200, terminal 403, namespaces and pods 200 or 503 and never 404), and the run may end without a working tunnel. Whether the address
changes depends on the engine, and the checks accept both outcomes.

### Receiver pinning

The recorder of an exec stream reads the client's WebSocket frames with its own model of the API server's reader
(`crates/jaunt-kube/src/receiver.rs`: every frame is one message, FIN and RSV are ignored, the first payload byte is the
channel, the length's high bit is cleared). `kube_pin.py` opens the exec WebSocket of dave by hand through the gate
(`stand/wsexec.py`, TLS with the user certificate), runs in the pod a program that puts the terminal in raw mode and writes every
byte it reads into a file, sends the vector, and then compares the file with the `i` events of the cast of that exec. The
invariant is that every byte the pod received is in the cast in order; a vector where the pod got a byte that the cast does not
hold fails the step. Every vector also pins what the pod must receive and how the connection must end (a normal close with the
pod's program finished): only the unmasked frame, the 40 MiB header and, as an alternative to the delivered bytes, the 64-bit
length with the high bit may end with the connection cut and nothing in the pod, and the first two must show `protocol_error`. Measured against k3s 1.35.10 (the API server's own handler):

| vector | the pod received | the cast holds | end |
|---|---|---|---|
| one binary frame | the payload | the same | close 1000 |
| FIN=0 binary, then a continuation with a channel byte | `AAABBB` (each frame one message) | `AAABBB` | close 1000 |
| FIN=0 binary, then a continuation without a channel byte | `AAA` (`B` read as channel 66 and dropped) | `AAA` | close 1000 |
| text frame (opcode 1) | the payload | the same | close 1000 |
| 40 000 and 70 000 byte frames (16-bit and 64-bit length) | all bytes | all bytes | close 1000 |
| RSV1 set | the payload | the same | close 1000 |
| ping of 126 bytes, unsolicited pong, then data | the data; the API server answered with a 125 byte pong | the data | close 1000 |
| resize with valid JSON, then data | the data | the data | close 1000 |
| resize that is not JSON, then data | the data | the data, recording marked incomplete | close 1000 |
| close signal for channel 0, then stdin | the bytes before the close only | the same | close 1000 |
| 64-bit length with the high bit set (5 bytes) | the 5 bytes and the data after them | the same | close 1000 |
| unmasked client frame | nothing | nothing; the agent ends the exec, outcome `protocol_error`, recording incomplete | connection closed, no close frame |
| header that announces 40 MiB | nothing | nothing; the same `protocol_error` | connection closed, no close frame |

No vector made the pod receive a byte that the cast lacks. The recorder lane (4 MiB or 1024 messages held by the recorder) is a
constant of the agent (`KUBE_LIMITS`), not a setting, and the recorder keeps up with a pty, so the overflow path
(`recorder_overflow`) is not reached by this stand.

### What this run does not prove

- The enrolment of the agent from inside the pod through TLS (above).
- The API server's audit log is not enabled in k3s, so the impersonation is shown by `kubectl auth whoami` (the identity the API
  server computed) and not by a cluster audit event.
- Jaunt has no deny by namespace or resource: a deny rule selects clusters, Kubernetes groups and users, so the deny steps use
  those. The deny of a cluster is a closed connection (`Unable to connect to the server: unexpected EOF`), not an HTTP 403.
- `kubectl` 1.35 falls back to SPDY when the WebSocket upgrade is refused with 403 by the API server (an RBAC refusal of exec). The
  fallback is then refused by Jaunt, so the user reads `exec and attach over SPDY are refused while recording is required: this kubectl is older than 1.30 or fell back to SPDY after the API server refused the WebSocket exec; check your rights for pods/exec`
  instead of the RBAC message.
- The k3s stand has run only under podman on macOS; the hosted job has not run yet.
- The `--kube` run does not call `hygiene.finish` (it stops every container and sweeps all logs for ERROR lines and secrets). The Kubernetes scenario does its own sweep of the jauntd log and the log of the agent pod, and the agents on `node-a` and `node-b` are not swept.
- A failed run writes `k3s.log`, the resolver files of the k3s container, `e2e-network.json`, the agent pod (`agent-pod.log`, `agent-pod-previous.log`, `agent-pod.yaml`), CoreDNS (`coredns.log`, `coredns-previous.log`, `coredns-describe.txt`, `coredns-pod.yaml`, `coredns-configmaps.yaml`), `kube-events.txt` and `kube-pods.txt` next to the other logs in `target/e2e/logs/debian-13-kube` before the k3s container is removed.

## PostgreSQL

`just e2e-db` (`python3 e2e/run.py --db debian:13`, also written `--only db`) runs `enrol`, `logins` and then `scenarios/db.py` (with `db_kit.py`,
`db_access.py`, `db_sql.py`, `db_audit.py`, `db_cancel.py` and `db_limits.py`): the real `psql` 17 and `jaunt db proxy` or `jaunt db connect`
through the gate and the agent of `node-a` to a real `postgres:17`. The scenario is not in `SCENARIOS`: `just e2e` does not run it, and CI runs it in
its own job `e2e-db`. It needs only the engine of the other scenarios and the Linux binaries; it was run on a Mac under the rootful connection `podman-machine-default-root` (`E2E_PODMAN_CONNECTION`, above) and not under a rootless one. The scenario itself takes about 5 minutes on an idle machine, of which two waits of about a minute each are the agent picking up approvals (the services, and the changed `tls.server_name`) and one of up to 2.5 minutes is the sweep of the sessions that never started.

| piece | how |
|---|---|
| database | `docker.io/library/postgres:17` pinned by the digest of its multi-architecture index in `stand/pg.py`, pulled when the engine does not hold it. `e2e/container/pg.sh` copies the certificate files and `pg_hba.conf` from read-only mounts into `/etc/pgtls` with the owner PostgreSQL wants, then starts the image's own entrypoint; the data directory is a `tmpfs`, so no volume is left behind. Alias `pg.e2e.test` on the e2e network, `log_connections` and `log_disconnections` on, the log is the container log |
| server certificate | `e2e/container/mkcerts.sh pg`, the helper of the other certificates, run into `target/e2e/run/<project>/pg/certs`: a throw-away CA that is not the CA of the stand, a certificate for `pg.e2e.test`. The CA file is written to `/etc/jaunt/pg-ca.pem` on `node-a`, the only trust the agent has for the database |
| the database trusts Jaunt | the roots of the `db-client` authority are fetched from `GET /v1/admin/ca/db-client.pem` and become `ssl_ca_file`; `pg_hba.conf` is `local trust` (the container's own socket, for the checks of the scenario), `hostssl ... scram-sha-256` for the role `pwuser`, `hostssl all all <address of node-a>/32 cert clientcert=verify-full` and `host all all all reject`. Roles `app` and `readonly` have passwords that nothing uses; databases `shop` (table `items`, one row carries a marker made for the run) and `scratch` |
| agent | `node-a` announces three `postgres` services at `pg.e2e.test:5432` with `env=dbstand`: `pgdigest` (`audit.queries: digest`), `pgfull` (`text`) and `pgname` (`digest`), all with `max_query_bytes: 100` and `tls.server_name: pg.e2e.test`. The agent runs at `log_level: debug` for the scenario, so that every session leaves a line in its log. The admin approves them through the admin API as in the TCP scenario; the agent reads the approval about a minute later |
| people | alice and dave (`e2e-db`: users `app`, `readonly`, `pwuser`, names `shop` and `scratch`), bob and carol have no database role. The role is `e2e-db.yaml` in the policy directory, a second role `e2e-db-deny.yaml` (`deny.databases` for the name `scratch`) exists only during its step; both are removed at the end |
| client | `psql` is the `postgresql-client` of the Debian image (17.x), installed by the `Containerfile`, so the first run after this change rebuilds the image. `stand/pgraw.py` is a small client of the wire protocol copied into the client container for what `psql` cannot send: a CancelRequest with a wrong key, garbage and oversized startup packets, a replication startup, a password message nobody asked for, and a named prepared statement (`Parse`, `Bind`, `Execute`, `Sync`) |

What the scenario checks, in order (every step asserts what the user sees and what the audit trail records):

1. `jaunt db ls` lists the three databases for alice; bob and carol get "No reachable services."; the console resource list (`GET /v1/web/resources`) gives alice's users and names and nothing for bob and carol. `jaunt db ls` itself prints no users or names.
2. A wrong `tls.server_name` of `pgname` is announced by a `SIGHUP` reload and waits as a revision, the approved one keeps serving, and the admin approves the change. The agent applies an approval within about a minute, so this step only starts the clock; the refusal is checked in step 11.
3. `psql` through the default socket: select, insert, a transaction with a savepoint and one that rolls back, two statements through the extended protocol (`\bind`), `COPY TO STDOUT` and `COPY FROM STDIN`; the database sees `ssl`, the subject `CN=app` and the address of `node-a`; an error of the database reaches `psql` unchanged. Through `--tcp` on loopback the same; `0.0.0.0`, a documentation address and `localhost` are refused by the CLI before it listens.
4. A user, a name or both outside the policy are refused with `access denied` and an `authz.service.deny` event (`no_matching_role`); bob is refused at the gate; a `deny` for the name `scratch` refuses it although a role allows it (`denied_by_rule`), the other name still works, and removing the file restores it. None of these reaches the database log.
5. Garbage, an oversized startup packet and a replication startup get `FATAL 08P01` and no session in the trail or the database log, and each is followed by a normal session.
6. A CancelRequest with a wrong key, and one for an unknown process, does nothing to a running `pg_sleep`, and the database log has no line for them (`wrong key in cancel request`, `did not match any process`), because the agent does not forward them. The control: the same two requests sent by the raw client straight to the database do leave exactly those two lines. The same session is then cancelled by the database.
7. A role that needs a password: `psql` reads "the database asked for a password: configure the cert authentication method for Jaunt" and `db.protocol_error` says `password_requested`. The `PGPASSWORD` typed there never leaves `psql`, because the agent answers with the error before the database could ask for it; it is scanned for all the same, but it proves little. A password message sent by hand to a session that did not ask for one closes the session (`client_unexpected_message`), and that marker, which really reached the agent, is the proof that the trail, the log of `jauntd`, the agent log and the proxy output hold no password.
8. Digest mode: `db.query` has the SHA-256, the length and the command and no text. Text mode: the text up to `max_query_bytes` with `truncated`, the SQLSTATE and the message of each error, `ALTER ROLE ... PASSWORD` and `CREATE ROLE ... PASSWORD` written masked with no digest and the message of the failed one withheld, a prepared statement as `extended` with its text, and the bound values of an unnamed and of a named statement never written. A unique marker of each kind (digest literal, password, bound value, result row) is then searched in the whole trail, the log of `jauntd`, the log of the agent and the output of every proxy; each scan first checks that those sources hold the sessions in question and that the text-mode literal is found in the trail and the `jauntd` log.
9. Ctrl-C in `psql` started by `jaunt db connect` (a pseudo-terminal): the statement ends with `canceling statement due to user request`, the session answers the next statement, and the trail has `db.error` 57014 and the statement counts of `db.session.end`.
10. After the approval of step 2 the agent refuses `pgname`: the user sees `the Jaunt service is not available`, the agent log says `the database certificate does not carry the expected name`, the database logs no authorised connection of the agent for the refused attempts, and the other services still work. The right name needs a new approval (step 13 starts it, step 15 waits for it).
11. Revoking dave with `jauntd revoke user` ends a running `pg_sleep` and an idle `psql`, closes the idle backend, refuses the next connection at the gate (`authz.service.deny` phase `route`, reason `revoked`, and the line of the proxy that says so); both sessions end as `revoked` in the trail and in the sessions list. A separate step asserts that the agent has cancelled the running statement, so the database backend of the revoked session is gone. Lifting the revocation and signing in again restores access.
12. The sessions list (`GET /v1/admin/sessions?kind=db`) shows `db_user`, `db_name` and the service of every session the trail started, every ended session has a reason, none is active, and the sessions that were refused before they started (recorded as `routed` with no login) are closed by the sweep of the server (a grace of 120 s and a tick of 30 s); the step waits for that and prints the measured time.
13. `pgname` serves again once the agent has the approved right name.
14. A documented limit, recorded and not asserted: a raw client sends two `select pg_sleep(60)` statements back to back and dave is revoked; the step prints what the client read, whether the database still runs something for the session after the cut, and the audit events of the session (the session must end in the trail).

### What this run does not prove

- Control limits the database certificates it issues to 16 in a burst and 20 a minute for each user (`crates/jaunt-control/src/db_client.rs`); past that the user is refused with `access denied` and `authz.service.deny` says `issuance_limited`. The scenario keeps its own connections under that: `paced` in `stand/db.py` is a token bucket of 12 in a burst and 15 a minute for each user, counted in the client (every `psql`, interactive `psql` and raw session start, including the polling of `wait_serving` and of the refusal step), so it is deterministic and stricter than the real 16 and 20. The cleanup step prints how many connections had to wait and the total and longest wait of the run; the last run printed 66 connections, 17 of them waited, 37.9 s in total, the longest 3.6 s. The limit itself is not tested.
- The idle timeout of a database session: the product has none for `postgres` (`idle_timeout_secs` exists only for `tcp`); a session lasts as long as control grants it, at most 24 hours.
- The rotation of the `db-client` authority and a database on another host than the agent's network.
- GUI clients and drivers other than `psql` 17 and the raw client; `sslmode=require` on the socket (the CLI asks for `sslmode=disable`).
- The docker engine of the CI job has not run this scenario: it was run only under rootful podman on macOS. What the stand asks of the engine is `run` with `--tmpfs`, `--network-alias`, read-only bind mounts and a digest-pinned `pull`, `inspect` for the address of `node-a`, `logs` and `exec`; none of it is specific to podman, but it is unverified on docker.
- A failed run writes `postgres.log` next to the other logs in `target/e2e/logs/debian-13-db` before the database container is removed.

## The browser run

`just e2e-web` starts the same stand with the TLS edges published on `127.0.0.1:18443` and `:18444`, enrols the nodes,
signs in, opens a live session and two pending enrolments, and then runs `web-tests/e2e/real.mjs` (Playwright,
Chromium) against the real console at 380 and 1440 px: sign-in through the fake IdP, the resource list, approval of a
pending enrolment through the UI, the session list, and a revocation from the UI. Before each width it signs in as
`dave` and opens a web terminal on `node-a` as `deploy` through the Terminal screen: `echo hello-$((6*7))` must show
`hello-42`, `seq 1 200000 | tail -n 1` must show `200000`, a window resize must change `stty size` to the size the page
shows, and `exit` must show the ended state with exit status 0. The runner then checks that each of these sessions has a
complete recording whose cast contains `hello-42` and exactly one `terminal.opened` (with `client_addr`) and one
`terminal.closed` event. `web-tests/e2e/recording.mjs` opens
the session detail of a recorded session, presses "Watch recording", reads the typed text from the terminal buffer
(the terminal draws on a canvas, so the script captures the `Terminal` instance with an init script), checks that the page
does not overflow horizontally and that the canvas holds painted text, and fails on any CSP violation, on any console
error and on any HTTP response of 400 or above except 401 and 429 (the 401 is the console probing for a session before
sign-in; both scripts ignore only these two statuses, and the browser's own "Failed to load resource" console line is
dropped because the response check names the URL). The browser ignores TLS errors
(`ignoreHTTPSErrors`) only because the TLS edge of this stand uses a certificate of a throw-away test CA. Screenshots go to
`target/e2e/screenshots/`. Prepare once with `cd web-tests && npm ci && npx playwright install chromium`.

## The CA rotation run

`just e2e-rotation` (`python3 e2e/run.py --rotation debian:13`) runs the rotation scenarios on their own stand with
a 120 s user certificate lifetime and three nodes: `node-a` (the current agent), `node-b` (the current agent, enrolled
but started only during the rotation, so the server counts it as offline) and `node-c` (an agent of an earlier
commit, `22aea38`, which only speaks the first trust version). `e2e/build-old-agent.sh` builds that agent once from
`git archive` of the pinned commit into `target/e2e/old-agent/<full sha>/jaunt-agent`. The commit must be present in
the clone, so CI needs the full history. A step of `rotation_setup` checks by sha256 that `node-c` runs that binary
and `node-a` the current one. `--only` on a rotation scenario also runs every scenario before it, because they build
on each other.

The scenarios, in order: `rotation_setup`, `rotation_user` (user CA A to B), `rotation_host` (host CA A to B),
`rotation_force` (a node that cannot read the trust set, `promote --force`, `retire --force`) and `rotation_audit`.
Every wait is a named step of `Kit.wait` with a deadline that polls `jauntd ca status --json`, the audit or an ssh
probe; the final step prints each wait with the time it took.

### Deadlines

A deadline is the worst case of the product plus the cost of one poll, not the typical time. The watcher of the
daemon runs every 10 s, an agent adds up to 5 s of jitter before it reads a trust set it was told about, and a
poll is one command that can take a few seconds on a loaded machine.

| wait | deadline | why |
|---|---|---|
| live nodes report the new trust id after `add-next` | 25 s | tick 10 s + agent jitter 5 s + polls. The brief said 15 s, which a correct product can miss; this is a deliberate deviation |
| `ca.reloaded` after `promote`, `retire`, `add-next` | 30 s | tick 10 s + audit flush + poll |
| the second `add-next` leaves only `node-b` behind | 35 s | tick + jitter + polls |
| the gate presents the new host key | 30 s | tick 10 s + re-issue + one ssh probe per poll |
| `node-a` and `node-b` renew their host certificates | 420 s | trust tick + jitter 5 s + renewal jitter up to 300 s + poll |
| certificates signed by the old key expire | 240 s | certificate lifetime 120 s |
| `node-c` presents the new key after `enroll --replace` | 90 s | |
| `node-b` loads the trust set after the block is lifted | 90 s | agent retry backoff is capped at 60 s |
| `node-b` connections are reset by the firewall rule | 90 s | agent keepalives, 20 s to 30 s |

### Sessions

An open session ends when the certificate it was opened with expires (the gate disconnects it), so with a 120 s
lifetime one session cannot last the whole run. `Kit.keep_session` opens a session before every change and
`Kit.check_session` accepts only two states: still counting, or ended by the expiry of its certificate no earlier than
that expiry. `rotation_force` restarts the daemon with a 15 minute certificate lifetime first: its forced steps need a
certificate that is still valid after several slow commands, and nothing in them waits for an expiry. The restart
keeps the keys, the database and the enrolments of the agents.

### The stale agent

The step needs `NET_ADMIN` and `iptables` on `node-b`: an `iptables` string match refuses new connections that offer
the agent API protocol (ALPN `jaunt-agent/1`) while the tunnel protocol still connects, and a short blanket reset
removes the existing API connection first. The first step of `rotation_setup` adds and removes both rules and names
the missing kernel module (`xt_string`, `ipt_REJECT`) or capability if the host cannot do it.

What it proves: `promote` is refused with exit 3 naming `node-b`, `node-b` refuses a certificate signed by the new
key with `Permission denied (publickey)` and logs a new `untrusted_ca` denial, and `node-b` loads the trust set within
the deadline without a restart once the block is lifted.

### What this stand does not prove

- The refusal-triggered re-read of the agent (the `wake: untrusted_ca` path of `trust.rs`) is not exercised. While the
  API is blocked the agent stays inside its retry loop, which ignores refusals, and `node-b` recovers through the
  announce retry with backoff. That path is covered only by the agent unit test in `crates/jaunt-agent/src/trust/tests.rs`.
- Pre-rotation certificates with a `NULL` signer (the database is new), the 20 minute rule that makes an agent
  offline (`node-b` is offline only because it never started), the renewal of an old-protocol agent at half of its
  lifetime (see below), the internal CA and the age key of a Kubernetes Secret.
- The gate refusing a certificate of a retired key is shown only with `retire --force`: after a normal `retire` every
  such certificate has expired and the SSH agent has dropped its key.
- One sample of the renewal jitter per run.

### Notes for the owner

- The brief's "K1 keeps working until `retire host`" contradicts the design. `promote host` waits until every
  certificate issued before `add-next host` has expired, so a real client with only the old host key cannot exist at
  promote time. The K1 of this stand is artificial: the old `known_hosts` plus a fresh certificate. The stand shows that
  it works before `promote` and that the gate itself refuses it afterwards (`Host key verification failed`, before
  authentication); that is the reason for the promote check.
- Product finding: an old-protocol node leaves the host-retire block only by re-enrolment (`enroll --replace`). A
  restart does not renew its certificate, because it renews at half of seven days. Until then `retire host` stays
  refused naming the node.
- The first real run of the `e2e-rotation` CI job is unverified: it has only been run locally. The job needs the
  `xt_string` kernel module on the runner and the full git history; the first step of the scenario reports a missing
  module plainly.

## Reading a failed run

Each step prints `PASS` or `FAIL` with its time and the reason. The logs of every container and the node-side files
(`sshd.log`, `agent.log`, `enroll.log`) are written to `target/e2e/logs/<image>/`; CI uploads them. `--keep` leaves the
containers running: `podman exec -it jaunt-e2e-client bash`, `podman logs jaunt-e2e-jauntd` (human log on stderr, audit
JSONL on stdout), then `just e2e-down`.

## Adding a scenario

1. Create `e2e/scenarios/<name>.py` with `def run(stand, report)`; every check is a `with report.step("...") as step:`
   block that calls `step.expect(condition, message)`.
2. Add it to `SCENARIOS` in `e2e/scenarios/__init__.py`; scenarios run in that order and share the logged-in users.
3. Useful helpers on `stand`: `login(user)`, `ssh(user, node, command)`, `ssh_stream(...)` for long sessions,
   `api(method, path, body)` for the admin API with the admin web session, `audit_events()`, `jauntd(...)` for the
   server CLI, `on_node(...)`, `restart_jauntd(cert_ttl_secs)`. `marker = stand.marker()` at the start and
   `audit.after(stand.audit_events(), marker)` (module `stand.audit`) scope audit assertions to one scenario.
4. CA rotation (S30) and further recording cases attach the same way: `jauntd ca ...` runs through `stand.jauntd`,
   interactive sessions through `stand.interactive.Interactive`, and the browser deliverable is `just e2e-web`.

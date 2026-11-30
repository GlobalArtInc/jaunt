# Operations

Runbooks for running Jaunt for a year. Each one has a trigger, the commands, what you see, how to go back and what not to do. Commands that start with `jauntd` run on the control host as the service account, with the configuration file named:

```sh
alias jd='sudo -u jauntd jauntd --config /etc/jaunt/jauntd.yaml'
```

The outputs below were captured from a real run of [quickstart.md](quickstart.md). Values such as fingerprints and ids differ in your installation.

Contents: [Revocation](#revocation), [CA rotation](#ca-rotation), [Internal CA pin](#internal-ca-pin), [Enrol many nodes with join tokens](#enrol-many-nodes-with-join-tokens), [Agent in a cluster](#agent-in-a-cluster), [Recordings](#recordings), [Backup and restore](#backup-and-restore), [Upgrade and rollback](#upgrade-and-rollback), [Limits](#limits), [Audit](#audit), [Troubleshooting](#troubleshooting), [Web terminal](#web-terminal), [Resources in the console](#resources-in-the-console), [Administering from the command line](#administering-from-the-command-line).

## Revocation

**Trigger:** a laptop is lost, a person leaves, a certificate leaks, a node is compromised.

A revocation has a kind: a **user** (every certificate the user has or will get until the revocation is removed), a **serial** (one certificate) or a **node**.

```sh
jd node list
jd revoke user 4e06bbeb-7371-4ac9-8203-5bedb42fa80b --reason "left the company"
jd revoke serial 3 --reason "laptop lost"
jd revoke node web-01 --reason "host compromised"
jd revocations list
```

The user id and the serial are in the audit events `cert.issued` and `session.start`, and in the console (Sessions and Revocations pages). The command prints:

```text
revoked user 4e06bbeb-7371-4ac9-8203-5bedb42fa80b (revocation cb639e56-c9a5-4365-a402-8e9c71a228a2)
if a jauntd that uses this database is running, it refuses new connections for it at once and closes its live sessions within about a second, at its next revocation check
```

What is cut, measured on the test stand: a running `ssh` session ended 1 second after the command; the client printed `Received disconnect from ... port 2222:11: jaunt: access denied or node unavailable`. New connections get `channel 0: open failed: connect failed: jaunt: access denied or node unavailable`. Web terminals of the user close with code 4001. Revoking a user also ends the user's web sessions and API tokens (`web_sessions_ended` and `api_access_removed` in the `revoke.created` event). Revoking a node closes its tunnel, ends its sessions and removes it from routing.

Revocations are checked on every connection, because certificates carry identity and not rights. Nothing has to be distributed to nodes.

**Undo:** `jd revocations rm <revocation id>`. A removed user revocation accepts new connections at once, but the web sessions and API tokens that were deleted stay deleted: the user signs in again. A removed node revocation does not bring the node back: the node was removed, so its agent must enrol again (`jaunt-agent enroll --replace`) and be approved.

**Do not:** rely on a short certificate lifetime instead of revoking; a certificate is valid until its end. Do not revoke by editing the database. A change to a policy file (removing a user from a role) also takes effect on the next connection, but group changes in the identity provider only take effect when the user signs in again, up to `cert_ttl_secs` (8 hours by default) later: revoke the user to cut access at once.

## CA rotation

**Trigger:** a planned rotation (once a year is reasonable), or a suspected leak of a CA key.

Jaunt has three authorities: the **user CA** signs user certificates, the **host CA** signs the certificates of the gate and the nodes, and the **internal CA** secures the agent connection. The user and host CAs rotate without downtime. Each has an `active` key, at most one `next` key and at most one `previous` key, and rotation is three commands: `add-next`, `promote`, `retire`. `promote` and `retire` check that the step is safe and refuse with exit code 3 when it is not.

Exit codes of `jauntd ca add-next|promote|retire`: 0 done, 1 error, 3 blocked by a check (nothing changed). `jd ca status` prints the state and what blocks the next step; `jd ca status --json` prints the same for scripts, with the counters and the lists of names (`behind_names`, `offline_names`, `names`). The counters are complete, the lists name at most the first 20 nodes. The running daemon notices a changed key directory within 10 seconds and tells the connected agents; each agent reads the new set after a random delay of up to 5 seconds. A command that changed keys ends with the line `applied within 10 s`; `status` and a blocked step (exit 3) do not print it. After `ca promote user-x509`, `POST /v1/certificates/x509` answers 503 `authority_unavailable` until the daemon has reloaded the keys (up to the reload interval, about 10 seconds); a slot that fails to load postpones the reload of the other slots that changed until it is fixed.

### User CA

```sh
jd ca status
jd ca add-next user
jd ca status
jd ca promote user
jd ca retire user
```

1. `add-next user` creates the next key and adds it to the trust set. Output: `user key <fingerprint> added as next` and `applied within 10 s`.
2. `promote user` makes the new key the signing key. It is blocked until every node that reads the trust set has the current set:

   ```text
   promote: blocked: 1 node behind (web-01)
   the promote check blocks this step, so it was not applied; --force skips the check and is audited
   ```

   Wait and run `jd ca status`; in the test stand the node was current after about 10 seconds. A node that has not read the trust set for 20 minutes counts as offline, is listed in `offline` and does not block. When the line `promote: ready` shows, run `promote`:

   ```text
   user key 0a365b... is active, 1be1de... is previous
   applied within 10 s
   ```

3. `retire user` removes the previous key and deletes its private key. It is blocked while certificates signed by the previous key (or issued before rotation was tracked) have not expired:

   ```text
   retire: blocked: 1 unexpired user certificate signed by a previous key or before rotation tracking
   ```

   With the default `cert_ttl_secs` of 8 hours that is at most 8 hours after `promote`. Running sessions are not cut by `retire`: the certificate is checked when the session starts.

### Host CA

Same three commands with `host`. The checks differ:

- `promote host` is blocked while unexpired user certificates exist that were issued before the clients learned the new host key (the clients learn it when they sign in): `promote: blocked: 1 unexpired user certificate issued before the current host keys were published`. This takes at most `cert_ttl_secs` after `add-next host`.
- After `promote host` the gate re-issues its own certificate at once, and every agent of the current version renews its host certificate within up to 5 minutes (random spread).
- `retire host` is blocked while a node still presents a certificate signed by the previous key. The refusal reads `retire: blocked: 1 node on a previous host key (web-01)` and `status` shows it as `nodes on previous host keys or untracked`. Nodes that were offline during the rotation renew when they start.

An agent from before the rotation work (it only speaks the first trust protocol) renews its host certificate at half of its 7 day lifetime, and a restart does not change that. `retire host` stays blocked naming it. The way out is to enrol the node again: `sudo jaunt-agent enroll --replace ...` and approve it. Update the agent and this does not happen again.

### Timings

Measured by the end-to-end stand (`just e2e-rotation`, three nodes, 120 second certificates, 61 steps): three runs on Debian 13 took 747, 832 and 690 seconds in all. The deadlines the stand allows are the worst cases of the product, not typical times:

| Step | Worst case |
|---|---|
| live nodes have the new trust set after `add-next` | 10 s watcher + 5 s agent delay |
| the gate presents the new host key after `promote host` | 10 s watcher + re-issue |
| agents renew their host certificates after `promote host` | up to 5 min delay |
| `promote user` unblocked | every node current |
| `retire user` unblocked | `cert_ttl_secs` after `promote` |
| `retire host` unblocked, current agents | minutes; old-protocol agents: re-enrolment |

### `--force`

`--force` skips the check of `promote` or `retire`. Use it for a compromised key: `add-next`, `promote --force`, `retire --force`, then revoke the affected users and certificates (see above), because `retire` does not end sessions. The command prints `forced past the check`. The audit event `ca.key.promoted` or `ca.key.retired` carries `forced: true`, `blocked: true` and the counters that the check had found (`nodes_behind`, `old_unexpired`, `nodes_old`), and `changed_by` names the operator (`cli:<USER>`).

Consequences of forcing: a node that has not read the new trust set refuses logins signed by the new key (`Permission denied (publickey)`, and the agent logs `agent.ssh.auth outcome=denied reason=untrusted_ca`) until it reads it. A stale agent recovers by itself within about a minute once it can reach the server; if it cannot reach the API, restart the agent. After `retire host --force`, users who have not signed in again still trust the old host key until their next sign-in.

**Do not:** edit `ca/` by hand; copy only some of the files from a backup; run two rotation commands at the same time (they take a lock and the second fails with a lock error); delete the previous key by hand instead of `retire`.

### The internal CA

Rotating the internal CA is not supported in v1. Its root lives 10 years, its private key sits in the same directory as the other two and the agents pin it. If it must be replaced (key leak or expiry), start over. Stop `jauntd`. Move the whole directory away: `sudo mv /var/lib/jauntd/ca /var/lib/jauntd/ca.old` (it holds the old age identity if you kept it there). Create new authorities with a new age identity: `sudo -u jauntd jauntd ca init --generate-identity --config /etc/jaunt/jauntd.yaml`. This prints the new `internal-ca` pin and writes the identity to `/var/lib/jauntd/ca/age-identity.txt`. If the identity belongs outside the data directory, move that file there and set `JAUNT_CA_KEY_FILE` for `jauntd` (`Environment=JAUNT_CA_KEY_FILE=...` in a unit drop-in). A bare `ca init` without `--generate-identity` needs `JAUNT_CA_KEY` or `JAUNT_CA_KEY_FILE` to point to an existing age identity and fails otherwise. Start `jauntd`, then run `jaunt-agent enroll --replace --ca-pin <new pin>` on every node and approve each. Delete `ca.old` after the last node is back; it holds the old keys. Replacing the whole `ca/` directory also replaces the user and host CAs; users sign in again and clients learn the new host key at that sign-in. Every node is unreachable until it is enrolled again. `jauntd ca add-next internal` answers `rotating the internal certificate authority is not supported in v1, see the runbook` and exits 1.

## Internal CA pin

Nodes trust the server's internal CA by a pin: `sha256:` and the SHA-256 of the root certificate. `jauntd ca init` prints it once. No `jauntd` command prints it again (`ca status` lists only the user and host keys). The root certificate itself is public and kept unencrypted, so the pin can be recomputed from the file:

```sh
sudo sh -c 'sha256sum /var/lib/jauntd/ca/internal/*.root.der'
```

The output is `<64 hex digits>  <file>`; the pin is `sha256:<64 hex digits>`. This is the same value `ca init` printed (checked on the test stand). If the data directory is lost together with all backups, the pin is lost with it; but then the CA keys are lost too and the previous section applies. Without `--ca-pin` the agent takes the root the server hands over during enrolment, so a first enrolment over a hostile network could be fooled. Use the pin.

## Enrol many nodes with join tokens

**Trigger:** you bring in many hosts at once (a fleet, a rebuild, a scaling group) and typing a code for each one is too slow, or no person is at the host.

A join token pre-approves a bounded number of enrolments. The agent reads the token from a file, and the server creates its enrolment already approved. No one types a code and no one compares fingerprints. The token is a bearer credential: whoever holds it can enrol a host inside its scope until it expires or runs out.

### What a token can and cannot do

| Property | Rule |
|---|---|
| node name | exactly one of `--name` (the only name accepted) and `--name-prefix` (any name that starts with it). A name is 1 to 63 lowercase letters, digits or `-`, starting and ending with a letter or digit; a prefix has the same characters, starts with a letter or digit and may end with `-`. Write `web-`, not `web`: `web` also matches `website` |
| labels | the node gets exactly the `--label k=v` pairs of the token, at most 16, repeated once per label (rules as for `--labels` of `enroll`: the key matches `[a-z][a-z0-9_.-]{0,62}`, the value `[A-Za-z0-9._-]{0,63}`). The agent's own `--labels` may only repeat pairs the token has; any other label is refused. An agent that gives no labels still gets all pinned ones |
| uses | `--uses`, 1 to 1000, default 1 |
| lifetime | `--ttl`, a whole number and one of `s`, `m`, `h`, `d` (`30m`, `2d`); at least 1 second, at most `7d`, default `1h` |
| replacing a node | only when the token has `--allow-replace` and the agent runs `enroll --replace` |
| services | `--service kubernetes:<name>[@k=v,...]`, at most 8, repeated once per service: the nodes enrolled with the token get that Kubernetes service approved when they announce it with exactly these labels, without an administrator (see [Services approved by the token](#services-approved-by-the-token)). Only `kubernetes` is accepted; the name follows the rules of a node name; the labels follow the rules of service labels (at most 16, the key `name` is refused); a service given twice is refused; all services of one token, written out, take at most 8192 characters |

A token cannot widen its scope, be extended, or be shown again: the server keeps only its SHA-256 hash. It does not identify the host that uses it, so keep the scope as narrow as the job allows. A node that enrols with a token gets a name inside the token's scope and exactly the token's labels. Policy gives access by labels, so a token that pins `env=prod` gives the new host every access that `env=prod` nodes have.

### 1. Create the token

On the control host:

```sh
jd join-token create --name-prefix web- --label env=prod --label role=web --uses 5 --ttl 2h
```

Exactly one of `--name` and `--name-prefix` is required. The token is the only thing printed on stdout (47 characters: `jt1.` and 43 more). The id and the expiry go to stderr:

```text
jt1.<43 characters>
```

```text
created join token 5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90 for node names starting with web-; 5 uses; labels env=prod,role=web; expires at 2026-11-26T14:00:00Z
the token above is shown only this once: put it in a file with mode 0600 owned by the agent's user and run `jaunt-agent enroll --token-file <file>`
```

Because stdout carries only the token, you can write it to a file that nobody else can read, and keep the terminal free of it:

```sh
(umask 077 && jd join-token create --name-prefix web- --label env=prod --label role=web --uses 5 --ttl 2h > join-token.txt)
```

That file lives on the control host and is owned by you. Deliver the token to the node through your own secret channel, then delete the file at once (`shred -u join-token.txt` or `rm -- join-token.txt`).

Exit codes: 0 done, 1 failed, 2 a usage error (a bad name, prefix, label, `--service`, `--uses` or `--ttl`, or both or neither of `--name` and `--name-prefix`). The command needs the database, so start `jauntd` once before the first token. Creating a token is audited (`join_token.created`).

### 2. Put the token on the node

The token must not appear in a command line, so type or paste it into a file. On the node:

```sh
sudo sh -c 'umask 077 && cat > /root/jaunt-join-token'
```

Paste the token, press Enter, then Ctrl-D. Or let your configuration management or secret store write the file. The agent refuses the file unless all of these hold:

- the mode is 0600 or stricter (no bit outside `rw` for the owner);
- the owner is the user that runs `jaunt-agent enroll` (under `sudo`, root);
- it is a regular file, and the last part of the path is not a symbolic link;
- it is at most 4 KiB, and it holds the token and nothing else (blanks and line ends around it are ignored).

### 3. Install, enrol, start

Keep the order from [install.md](install.md): install the service, then enrol, then start. `install` refuses a state directory that `enroll` has already filled.

```sh
sudo jaunt-agent install
sudo jaunt-agent enroll --server https://<host> --name web-01 --labels env=prod,role=web --ca-pin sha256:<hash> --token-file /root/jaunt-join-token
sudo systemctl start jaunt-agent
sudo rm -- /root/jaunt-join-token
```

Keep `--ca-pin` ([Internal CA pin](#internal-ca-pin)): the agent sends the token to the server it is talking to. The agent prints no code. It shows the fingerprints of its keys and the time by which it must collect its certificates (15 minutes), and then it enrols:

```text
tls key:      sha256:...
ssh host key: SHA256:...
expires at:   2026-11-26T12:15:00Z
```

```text
the join token was accepted; collecting the certificates
enrolled as node 3f9a... (web-01); certificates valid until 2026-12-03T12:00:00Z; start the agent with `jaunt-agent run`
```

On the control host the node appears with the token as its approver. The trail has `node.enroll.requested`, `join_token.used` (it takes the place of `node.enroll.approved`, which a join does not write) and, when the agent collects its certificates, `node.enroll.delivered`:

```sh
jd node list
jd join-token list
```

```text
NAME    STATE   CERT       LABELS             APPROVED BY                                      CREATED
web-01  active  delivered  env=prod,role=web  join-token:5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90  2026-11-26T12:00:00Z
```

```text
ID                                    NAME   LABELS             SERVICES  USES  EXPIRES               REVOKED               REPLACE
5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90  web-*  env=prod,role=web  -         4/5   2026-11-26T14:00:00Z  -                     no
a4e1d7c2-0b35-4f68-8e19-72c5b9d03a16  db-01  -                  -         1/1   2026-11-26T13:30:00Z  2026-11-26T12:40:00Z  yes
```

`SERVICES` lists the services the token approves with their labels, separated by `;` (see [Services approved by the token](#services-approved-by-the-token)). `USES` is the uses left and the uses allowed. The list never shows a token. An expired token stays in the list for about an hour and is then deleted; its audit events stay.

### Uses

A use is consumed in the same database transaction that creates the node and its approved enrolment. A refused attempt (wrong name, wrong labels, a name that is taken) consumes nothing.

A use is not given back once it is consumed. If the agent stops before it collects its certificates, the node stays: `jd node list` shows it `active` with `CERT` `pending`, and `none` after the 15 minutes, and the name is taken. To try again, remove the node and enrol again with a token that has a use left, or use `--replace` with a token that has `--allow-replace`:

```sh
jd node rm web-01
```

### Replacing an existing node

Replacing needs both sides: the agent runs `enroll --replace` and the token was created with `--allow-replace`. The old node is removed in the same transaction that consumes the use (`node.removed` with `reason: replaced` and the token as the actor), its open sessions are closed at once, and the new host takes the name. If closing the sessions fails the log says so and the periodic session sweep closes them. With `--replace` but without `--allow-replace`, an active name is refused (`replace_not_allowed`); `--replace` on a name that is free just enrols.

Note: `--allow-replace` lets whoever holds the token take over the name of a running node with a new host and new keys, and the policy that matches that name or its labels then reaches the new host. Use it only with `--name`, `--uses 1` and a short `--ttl`, and never with a prefix that covers production hosts.

### Revoke a token

```sh
jd join-token rm 5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90
```

```text
revoked join token 5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90 (4 of 5 uses were left)
```

Revoking stops new enrolments at once. It does not remove nodes that already enrolled with the token, nor enrolments whose certificates were not collected yet. Find those nodes by `join-token:<id>` in the `APPROVED BY` column and remove the ones you do not trust:

```sh
jd node list | grep 'join-token:5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90'
jd node rm web-03
```

Revoking does not take back the services the token approves either: a node enrolled with the token keeps them (see [Services approved by the token](#services-approved-by-the-token)).

Revoking an unknown id or a revoked token exits with 1 (`no join token has this id`, `the join token is already revoked`). `join_token.revoked` records the operator and the uses left.

### Join tokens from the console or the admin API

The console and admin clients manage the same tokens over HTTP (permission `nodes.approve`; a browser session with the CSRF header, a signed request or an automation token). The rules are the ones of `jd join-token create`: the same name and prefix checks, labels as for nodes (at most 16, the key `name` is reserved), 1 to 1000 uses (default 1), a lifetime of 1 second to 7 days (default 1 hour).

| Request | Answer |
|---|---|
| `POST /v1/admin/join-tokens` with `{"scope": {"exact": "web-01"}}` or `{"scope": {"prefix": "web-"}}`, and optionally `labels`, `uses`, `ttl_secs`, `allow_replace` and `services` (a list of `{"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}}`, `labels` optional and empty by default; see [Services approved by the token](#services-approved-by-the-token)) | 201 with the token fields and `secret` (`jt1.` and 43 characters). The secret is in this answer only: the server keeps its hash and never returns either again. 422 `invalid_name`, `invalid_prefix`, `invalid_labels`, `invalid_uses` or `invalid_ttl`; for `services` 422 `too_many_services` (more than 8), `service_kind_not_allowed` (not `kubernetes`), `invalid_service_name`, `invalid_service_labels`, `duplicate_service` (the same kind and name twice) or `services_too_long` (more than 8192 characters written out); 400 for an unknown field; 409 `too_many_tokens` when the caller already holds 50 live tokens, `too_many_server_tokens` when the server holds 500 |
| `GET /v1/admin/join-tokens?state=active\|spent\|revoked&created_by=&limit=&cursor=` | `{"join_tokens": [...], "next": ...}`, newest first, 100 a page by default and at most 500; `spent` is used up or expired; `created_by` keeps the tokens of one caller string. Each token carries `services` (kind, name, labels; `[]` when none). No secret and no hash |
| `GET /v1/admin/join-tokens/{id}` | the token with `uses_left` and `nodes` (the nodes enrolled with it, at most 500, `nodes_truncated` says when there are more) |
| `DELETE /v1/admin/join-tokens/{id}` | 204, at once; a second call answers 204 again and writes no event; 404 for an unknown id |

A live token is one that is not revoked, not expired and has uses left. The limit of 50 counts per caller string as the audit names it: `web:<user id>` for a browser, `signed:<user id>` for a signed request, `token:<token id>` for an automation token. One person signed in to the console and signing requests from the CLI therefore has two quotas, and each automation token has its own; the server-wide limit of 500 bounds them all. Tokens made with `jd join-token create` (`cli:<operator>`) are not limited. `join_token.created` and `join_token.revoked` name that caller in `created_by` and `revoked_by`. A request that is cut off after the token was stored still leaves the token in the list: revoke it if its secret was lost.

An automation token that holds `nodes.approve` can create join tokens like a person can: up to 7 days, up to 1000 uses, with the labels it chooses (labels drive policy, so a token that pins `env=prod` gives the enrolled hosts what `env=prod` nodes may reach) and with `allow_replace`. It can also create join tokens with `services`: the nodes enrolled with such a token get the named Kubernetes services, with the labels the join token pins, approved without an administrator, so the automation token decides which clusters policy selects by those labels, as an approval by hand would. Revoking the automation token does not revoke the join tokens it created. List them with `GET /v1/admin/join-tokens?created_by=token:<token id>&state=active` (`created_by` takes any caller string, for example `web:<user id>`) and revoke each with `DELETE /v1/admin/join-tokens/{id}`.

### Services approved by the token

A node that announces a service waits for an administrator with `nodes.approve` before the service is offered. For an agent in a cluster that starts unattended, the person who creates its token can make that decision in advance, for the service's kind, name and labels together:

```sh
jd join-token create --name kube-prod-eu --service 'kubernetes:prod-eu@env=prod' --uses 1 --ttl 1h
```

This matches the agent chart installed with `cluster.name: prod-eu` and `cluster.labels: {env: prod}` (`--set cluster.labels.env=prod`): the agent announces the Kubernetes service `prod-eu` with the labels `env=prod`, and the token approves exactly that. Write every label of `cluster.labels` after `@`, separated by commas (`kubernetes:prod-eu@env=prod,team=payments`); without `@` the service must announce no labels. If the chart's labels differ from the token's in any key or value, the service waits for an administrator, who sees the announced labels and approves or overrides them by hand.

The rules:

| Rule | What it means |
|---|---|
| only Kubernetes | a `postgres` or `tcp` service carries an address the node chooses, so it always waits for an administrator. A Kubernetes service has no address: the agent reaches the API server of the cluster it runs in |
| exact kind, name and labels | `kubernetes:prod-eu@env=prod` approves the Kubernetes service `prod-eu` announced with the labels `env=prod` and nothing else: not `prod-eu2` or `Prod-EU`, not a `tcp` service named `prod-eu`, not `prod-eu` with no labels, with `env=dev` or with `env=prod,team=x`. Policy selects clusters by their labels, so the agent cannot choose them: the token fixes them. Any other service or label set waits as before |
| only the nodes of the token | the approval belongs to the nodes enrolled with this token. Another node that announces the same name waits, and a node enrolled without such a token is not affected |
| the first approval only | the token approves a service of the node while the node has no approved revision of it. The service is approved with the labels the token pins; `APPROVED BY` and the audit actor are `join-token:<id>`. Changing the labels, `kubernetes.api` or `kubernetes.audit` later opens a new revision that waits for an administrator, as for any service (see [Service approval](#service-approval)), and the approved one stays the approved one meanwhile: the token never approves a second revision. Renaming the service makes it another service, approved by the token only if the token names it |
| the name held elsewhere | if another active node serves an approved service of that kind and name, the revision waits, exactly as an administrator's approval would be refused (`service_name_taken`). Once that node is removed, the next announcement with the pinned labels is approved by the token |
| the token's life | the approval outlives the token: it holds after the token expires, is used up, is revoked or is deleted, for the nodes already enrolled with it |
| the administrator's word | removing the service or rejecting a revision of it ends the token's approval for that service on that node: the next announcement waits for an administrator, and one that repeats a rejected announcement is not asked at all (see [Service approval](#service-approval)). This holds also when a pending revision is rejected while an earlier revision stays approved. Removing the node ends all of them |
| the limits | the caps on services stay: 128 live and 64 pending services per node, 8 removed revisions kept per service. An announcement over a cap is refused whole, approvals included |

The approval writes `service.requested` (actor: the node) and `service.approved` (actor: `join-token:<id>`). `join_token.created` lists the approved services in `services`. Revoking a token never takes back what it approved: remove the service with `DELETE /v1/admin/services/{id}` or the node with `jd node rm`.

### When a token is refused

The agent always sees the same refusal, whatever the reason, so that someone who guesses tokens learns nothing:

```text
the server refused the join token: it is unknown, expired, used up or revoked, or it does not allow this name, these labels or --replace
```

The cause is in the audit event `join_token.refused`: `reason`, `join_id` (absent when the token is unknown or malformed), the requested `name`, `source_ip` and `source_network`. Refusals are noisy events without a `suppressed` count: each one is a separate event, and when the noisy audit queue is full the newest are dropped (see Limits), so a flood of guesses can hide some refusals from the trail. The reasons:

| `reason` | Cause | What to do |
|---|---|---|
| `malformed` | the text is not shaped like a join token (an agent never sends this) | look at `source_ip`: this is a hand-made request |
| `unknown` | no token has this hash: a mistyped or truncated token, a token of another server, or a token deleted an hour after its expiry | create a new token |
| `revoked` | the token was revoked | create a new token if the revocation was a mistake |
| `expired` | past its `--ttl` | create a new token |
| `used_up` | all uses are consumed | create a new token, or look for a node that was enrolled and never finished (see Uses) |
| `name_mismatch` | the node name is not the token's name or does not start with its prefix | fix `--name` on the agent, or create a token for that name |
| `label_mismatch` | the agent asked for a label that the token does not pin, or with another value | remove the label from the agent or create a token with it |
| `replace_not_allowed` | the agent used `--replace`, the name is active and the token has no `--allow-replace` | read the Note above before you create such a token |

When several of `revoked`, `expired` and `used_up` hold, the first of them in this order is reported. One answer is different on purpose: if the name is active and the agent did not pass `--replace`, the server answers `409` and the agent prints `the server refused the request: the name is already used by an active node; run again with --replace to replace that node`. That check runs before the token is read and writes no `join_token.refused` event. Attempts count against the `http.enroll` rate limit (429, see Limits).

### Do not

- Do not put a token in a command line, an environment variable, a chat message or a ticket. The agent and `jauntd` have no option for it, on purpose: arguments show up in the process list and in shell history.
- Do not create long-lived tokens. The limit is 7 days and the default is 1 hour. Create the token when you start the roll-out and revoke it when you finish.
- Do not reuse one token across environments. Make one token per environment and role, with its labels pinned, so that a leak in staging does not enrol a production host.
- Do not leave the token file on the node after enrolment, and do not copy it into an image or a backup.
- Do not give a prefix token more uses than the number of hosts you are bringing in.

## Agent in a cluster

**Trigger:** you give people access to a Kubernetes cluster. One agent runs inside the cluster as a pod: a Deployment with one replica and the strategy `Recreate`, under its own ServiceAccount.

The chart [deploy/helm/jaunt-kube-agent](../deploy/helm/jaunt-kube-agent/README.md) creates everything this section describes: the ServiceAccount, the Deployment, the empty state Secret, the Role, the ClusterRole for impersonation and a NetworkPolicy. Its README has the full procedure; in short, after you put the join token into the Secret `jaunt-join-token` (see [Enrol the cluster](#enrol-the-cluster)):

```sh
helm install jaunt-agent deploy/helm/jaunt-kube-agent --namespace jaunt \
  --set server=https://<host> --set caPin=sha256:<hash> --set cluster.name=prod-eu \
  --set joinToken.existingSecret=jaunt-join-token --set 'impersonation.groupNames={developers,sre}' \
  --set image.repository=<registry>/jaunt-agent --set image.tag=<tag> \
  --set 'networkPolicy.egress.apiServer.cidrs={<API server addresses>}' \
  --set 'networkPolicy.egress.jauntServer.cidrs={<Jaunt server addresses>}'
```

The chart names its objects `<release>-jaunt-kube-agent` (`jaunt-kube-agent` for a release of that name); with the release `jaunt-agent` of the examples here the Deployment is `jaunt-agent-jaunt-kube-agent`.

The agent is as strong as the identities it may impersonate: with `impersonate` on any user it can act as `system:kube-controller-manager`, which can read any Secret and mint tokens for any ServiceAccount, so without `impersonation.userNames` it is cluster-admin in effect (for example through the ServiceAccount of your GitOps controller). Read the risk statement in the chart README before you install it.

A pod loses its disk at every reschedule, but the node identity (keys and certificates) must survive it: an agent that loses its keys can come back only with a new join token. So the agent keeps the durable copy of its state in a Secret of its own namespace, `jaunt-agent-state` by default, and works from a copy in memory. There is no PersistentVolume.

### What the agent stores and when

The Secret holds the six enrollment files of the state directory under their own names: `state.json`, `tls.key`, `ssh_host_ed25519`, `x509.der`, `ssh_host_ed25519-cert.pub` and `ca-root.der`. `inner-ca.pub` is not stored: the agent makes a new inner CA at every start. A Secret written by an earlier version that still holds `inner-ca.pub` is accepted and that key ignored; the next write leaves it out.

These are the node's private keys. Whoever can `get` the Secret can act as the node. Whoever can `update` it could otherwise decide which control plane the agent trusts and connects to, which equals control of the agent: that is why `--ca-pin` is required with this backend, and the agent refuses a Secret, a planted state directory or an enrollment whose internal CA root does not match the pin. Even with the pin, `update` lets someone swap in another enrollment of the same server or break the agent. Keep `get` and `update` on the Secret to the agent and to cluster administrators, and encrypt Secrets at rest in etcd (an `EncryptionConfiguration` for `secrets` on the API server), so that a copy of etcd or of its backups does not hold the keys in the clear.

At every start the agent:

1. reads the Secret (it must exist; the agent may not create it);
2. if the Secret holds an enrollment, checks it and writes the files into the state directory with mode 0600, the directory 0700. A key that is not one of the names above, a value that is not base64, a file over 64 KiB, a Secret over 1 MiB, a missing file, a file that the agent cannot load, or a CA root that does not match `--ca-pin` stops the agent with exit status 1 and a message that names the problem. The Secret is not changed;
3. if the Secret is empty, reads the join token once from `--join-token-file`. While the file is missing (kubelet may be replacing it) it looks again every second, up to 10 times. It then writes the Secret back unchanged, to learn that it may update it before it spends the token: without `update` it stops and the token stays unused. It enrols with `--server`, `--name`, `--labels` and `--ca-pin`, and writes the new state into the Secret before it connects to the server. If the write fails it retries (from 1 second up to 60 seconds), logs `agent.state.persist_failed` and does not serve meanwhile. The token is never logged and not kept after the enrollment. A stop signal during the enrollment ends the agent at once; the token may then count as used;
4. if the Secret is empty and there is no token file after these attempts, stops with exit status 1 and says which token to create.

If the Secret is empty but the state directory still holds an enrollment from an earlier start of the same pod (the container restarted after enrolling and before the Secret was written), the agent checks it like a Secret (including `--ca-pin`) and stores it instead of enrolling again.

After the start, every certificate renewal is written to the Secret. A failed write does not stop the agent: it retries from 1 second up to 60 seconds and logs `agent.state.persist_failed` at error level at most once a minute; the certificates already in the Secret stay valid until their own end, and a renewal at the next start replaces them. At shutdown the agent makes one last attempt.

Writes use the `resourceVersion` of the Secret. When the Secret changed meanwhile, the agent reads it again and writes its files over the new version, keeping labels and annotations that others set. When the Secret now holds a different enrollment (another replica, or an old pod that is still running), the agent logs `agent.state.foreign_enrollment`, does not overwrite it and stops with exit status 1. Run exactly one replica with `strategy: Recreate`.

### What the pod needs

| Item | Value |
|---|---|
| ServiceAccount token | mounted (the default `automountServiceAccountToken`). The agent reads `token`, `ca.crt` and `namespace` from `/var/run/secrets/kubernetes.io/serviceaccount` and rereads the token when kubelet rotates it and at least every minute. It talks to the API server at `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT` when kubelet sets both, else at `https://kubernetes.default.svc`, with TLS 1.2 or 1.3, a 10 second timeout, no proxy and no redirects. Outside a pod (no token file) `--state-backend kubernetes` is refused |
| state Secret | created empty before the agent starts, for example `kubectl -n jaunt create secret generic jaunt-agent-state`. Another name goes into `state.secret_name` |
| RBAC | a Role in the agent's namespace with exactly `get` and `update` on `secrets` with `resourceNames: [jaunt-agent-state]`, bound to the ServiceAccount. The agent sends only `GET` and `PUT` to `/api/v1/namespaces/<namespace>/secrets/<name>` and nothing else on this path |
| join token | a Secret mounted as a file at `/var/run/secrets/jaunt/join-token` (or `--join-token-file`), with `defaultMode: 0440` and the pod's `fsGroup` set to the agent's gid, as the chart does: the file stays root's, and the group read bit is what lets the non-root agent read it (`0400` leaves it unreadable for the agent). The file may be a kubelet link inside its directory; it must be a regular file of root or the agent's user that group and others cannot write, at most 4 KiB, holding only the token. After the first start it is no longer read; remove it |
| state directory | an `emptyDir` with `medium: Memory`. Point `state_dir` (or `--state-dir`) at a directory below the mount, such as `/var/lib/jaunt/state` with the volume on `/var/lib/jaunt`: the agent creates it with mode 0700 and refuses a directory that belongs to another user |
| configuration | `ssh.enabled: false` and no `host_users.enabled: true`: the pod has no sshd and no host accounts. The agent never reads `/etc/ssh` then |

The agent configuration in the pod:

```yaml
ssh: { enabled: false }
state: { backend: kubernetes }
state_dir: /var/lib/jaunt/state
services:
  - kind: kubernetes
    name: prod-eu
    kubernetes: { api: in-cluster, audit: mutating }
```

and the command:

```sh
jaunt-agent run --config /etc/jaunt/agent.yaml --server https://<host> --name kube-prod-eu --ca-pin sha256:<hash>
```

`--state-backend kubernetes` does the same as `state.backend: kubernetes`; when both are given they must agree. `--server`, `--name`, `--labels`, `--ca-pin`, `--join-token-file` and `state.secret_name` are refused with the file backend, and `--server`, `--name` and `--ca-pin` are required with the Kubernetes one. The pin is the `internal-ca` line that `jauntd ca init` printed; see [Internal CA pin](#internal-ca-pin) to compute it again. It is checked at the enrollment and against the CA root in the Secret at every start.

The agent announces the Kubernetes service at every connection, like any other service; an administrator approves it, or the join token when it was created with `--service kubernetes:<name>@<labels>` naming the same labels (see [Services approved by the token](#services-approved-by-the-token)). The chart is [deploy/helm/jaunt-kube-agent](../deploy/helm/jaunt-kube-agent/README.md) (see its README for the values and the token). The image is the `agent` target of the repository `Dockerfile` (`podman build --target agent .`): the agent binary alone, running as uid 65532.

The agent reads its configuration only when the pod starts. `helm upgrade` replaces the pod when the rendered ConfigMap changes (the Deployment carries its checksum in the annotation `checksum/config`). After a manual edit of the ConfigMap restart the agent yourself: `kubectl -n jaunt rollout restart deployment/<release>-jaunt-kube-agent`. The agent does not watch the mounted file: kubelet updates a ConfigMap volume by swapping its `..data` link, and following those swaps safely, without ever reading a mix of two versions, is not built. A restart costs little here: the agent in a cluster serves no SSH, and `kubectl` clients connect again.

### Enrol the cluster

Create a token that allows exactly this name and approves the cluster's service, then put it into the token Secret:

```sh
(umask 077 && jd join-token create --name kube-prod-eu --service 'kubernetes:prod-eu@env=prod' --uses 1 --ttl 1h > join-token.txt)
kubectl -n jaunt create secret generic jaunt-join-token --from-file=join-token=join-token.txt
shred -u join-token.txt
```

Start the Deployment. The pod log shows the fingerprints, `the join token was accepted` and then `starting the agent`. `jd node list` shows `kube-prod-eu` approved by the token, and the service `prod-eu` is approved by the token as soon as the agent announces it with the labels `env=prod`. Without `--service`, or when the agent's configuration gives the service other labels, the service waits for an administrator. Delete the token Secret afterwards:

```sh
kubectl -n jaunt delete secret jaunt-join-token
```

### After losing the Secret

When the state Secret was deleted or emptied, or holds an enrollment the agent refuses, the node keeps its name on the server and the agent cannot prove that it is that node any more. It enrols again only with a new join token that allows replacing that name. The agent always asks to replace when it enrols from a token, so the token decides.

Make the Secret empty: create it again when it was deleted, or remove its data when the agent refuses it:

```sh
kubectl -n jaunt create secret generic jaunt-agent-state
kubectl -n jaunt patch secret jaunt-agent-state --type=json -p='[{"op": "remove", "path": "/data"}]'
```

Then give the agent a replace token and restart it:

```sh
(umask 077 && jd join-token create --name kube-prod-eu --allow-replace --service 'kubernetes:prod-eu@env=prod' --uses 1 --ttl 30m > join-token.txt)
kubectl -n jaunt create secret generic jaunt-join-token --from-file=join-token=join-token.txt
shred -u join-token.txt
kubectl -n jaunt rollout restart deployment/jaunt-agent-jaunt-kube-agent
```

The old node is removed in the same step (`node.removed` with `reason: replaced`), its sessions end, and the new keys take the name. Without `--allow-replace` the server refuses the token and the pod restarts with `the server refused the join token`, which asks for a token created with `--allow-replace`; the audit event `join_token.refused` on the control host names the reason, `replace_not_allowed`. Read the Note in [Replacing an existing node](#replacing-an-existing-node) before you create such a token.

### Do not

- Do not run two replicas or the `RollingUpdate` strategy: the second pod stops with `agent.state.foreign_enrollment`, and with a replace token it would take the name over.
- Do not grant `list`, `watch` or `create` on Secrets to the agent: it needs only `get` and `update` on its own Secret.
- Do not edit the state Secret by hand. A key the agent does not know, or a changed file, stops the next start.

## Recordings

### What is recorded

Recording is on when `recordings.dir` is set (or `recordings.store: s3`). `dir` has no default; `/var/lib/jauntd/recordings` in this guide is only the quickstart's choice. The rules in the code:

- A shell session with a terminal is recorded as an asciicast v2 file (`.cast`) of what the terminal printed, uploaded by the agent while the session runs, in compressed chunks with a SHA-256 each. `ssh -t host command` also gets a terminal and is recorded.
- A command without a terminal (`ssh host command`), `scp`, `rsync` and `sftp` leave only metadata: the command or the fact, the exit status and the byte counts. Port forwards are not recorded.
- `kubectl exec` and `kubectl attach` are recorded under a child session of the Kubernetes session when the role sets `recordExec` (the default). With a terminal it is a `.cast` like a shell: the terminal size comes from the first resize kubectl sends (80x24 without one), the command line is the first marker, input is recorded only with `recordInput`. Without a terminal it is a metadata recording only (the command, the exit status and the byte counts); control refuses terminal output for it. A malformed resize frame, or any other frame of the exec channels that the recorder cannot interpret, marks the whole recording incomplete (`recording_incomplete: true` on `kube.exec.end`) while the exec goes on. This is deliberate: kubectl does not send such frames, so a client that breaks the channel rules is treated as suspect, and the trail says that its recording cannot be trusted instead of showing a recording that may miss what the client did. In an exec with a terminal, a frame that breaks the WebSocket rules (an unmasked client frame, a payload over 32 MiB) ends the exec as `protocol_error`, and its recording is marked incomplete the same way; in an exec without a terminal such frames are passed on, since only its metadata is recorded. The agent reads the WebSocket frames of `v5.channel.k8s.io` and `v4.channel.k8s.io` (kubectl 1.30 and newer). Older kubectl speaks SPDY, whose frames the agent does not read: while `recordExec` is on, exec and attach over SPDY get 403 `exec and attach over SPDY are refused while recording is required: this kubectl is older than 1.30 or fell back to SPDY after the API server refused the WebSocket exec; check your rights for pods/exec`; with `recordExec: false` they pass unrecorded. `kubectl port-forward` is never recorded. See [Events of Kubernetes, database and TCP sessions](#events-of-kubernetes-database-and-tcp-sessions).
- What the user types is recorded only when the role sets `recordInput: true`. Passwords typed with echo off still appear in an input recording; plan for that.
- There is no switch to turn recording off per role. Without `recordings.dir` nothing at all is recorded. Policy has no key for disabling the terminal (`pty`): every session may use one, so no role can force "metadata only".

### Storage

| Backend | Layout | Notes |
|---|---|---|
| `directory` | `<dir>/<year>/<month>/<session id>.cast` and `.manifest.json` | the daemon refuses new recordings when less than `min_free_bytes` (1 GiB) is free |
| `s3` | `<prefix><year>/<month>/<session id>.cast` and `.manifest.json` in the bucket | recordings are staged in `staging_dir` and uploaded when the session is complete |

S3 needs these permissions on the prefix: `s3:PutObject`, `s3:GetObject`, `s3:ListBucket`, `s3:DeleteObject` and `s3:AbortMultipartUpload`. Add a lifecycle rule `AbortIncompleteMultipartUpload` (for example 1 day). Set no expiry rule you do not intend: the product never deletes recordings, and the bucket is a trusted store (anyone who can write to it can forge recordings). The manifest is the commit marker: an object `.cast` without `.manifest.json` is an unfinished upload, and the daemon removes such objects when it scans the bucket (at start and every 6 hours). Credentials come from `recordings.s3.access_key_file` and `secret_key_file` or from the `AWS_*` variables. More on conflicts and quarantine: `crates/jaunt-recording-s3/README.md`.

While a recording waits for the bucket, `staging_dir` holds `<year>/<month>/<session id>.cast.part` and `<session id>.manifest.pending`. If the object store is not reachable they stay there and the maintenance task of the daemon tries again every 5 minutes; after `max_wait_secs` (24 hours) it stops retrying and logs an error, keeping the files. A `.manifest.pending` that stays unreadable is moved with its cast to `<staging_dir>/quarantine/<session id>/` after five attempts, and the session is marked failed; nothing in quarantine is ever deleted by the daemon. At start, staged recordings are published or adopted again. A conflict between a staged and a stored object keeps both and answers `409 conflict`; see `crates/jaunt-recording-s3/README.md` for the table.

### What a restart does

A restart of `jauntd` closes the sessions of the earlier run (the log says `open sessions of earlier runs are closed at start`). A restart of the agent, or a lost tunnel, cuts the live sessions of that node. The agent keeps chunks that could not be sent in memory (up to `recording.session_queue_bytes` per session and `memory_budget_bytes` in all) and sends them when the tunnel returns; a restart of the agent process loses what was still in memory. A session whose recording stops arriving is closed by the server after `idle_timeout_secs` (2 hours) and marked incomplete or failed; the console shows it so. Measured on the test stand: a command on the node can run for 13 to 30 seconds after the tunnel broke.

### Playing, verifying, auditing

In the console, Sessions, choose a session and press Watch recording (permission `recordings.read`). The page serves the recording with restrictive headers (`Content-Security-Policy: sandbox`) and refuses recordings larger than `max_playback_bytes` (64 MiB). Each view writes a `recording.viewed` event.

```sh
jd recordings verify 3d1c2c3b-7e97-4af0-a689-19a1c1d693db
```

```text
recording 3d1c2c3b-7e97-4af0-a689-19a1c1d693db verified: 1 chunks, 222 bytes, complete, cast sha256 0190bbd4...
```

`verify` recomputes the digests of the stored cast against the manifest. Exit 0 verified, 1 failed or not found (`no recording is stored for session ...`), 2 for an argument that is not the id of an SSH session or of a Kubernetes child session (`kx-` and 32 hexadecimal digits).

### Retention

The product deletes no recordings. Directory and bucket grow until you delete files. Delete by age with `find <dir> -name '*.cast' -mtime +365 -delete` (and the matching `.manifest.json`) or a bucket lifecycle rule, and keep the audit events: they outlive the recordings in the database for `audit.retention_days`. Deleting files does not delete the session rows in the database.

Events: `recording.completed`, `recording.rejected`, `recording.viewed`, `recording.mismatch` (the agent and the server disagree about completeness).

## Backup and restore

What is where, under `data_dir` (`/var/lib/jauntd`):

| Path | Contents | Secret |
|---|---|---|
| `jaunt.db`, `jaunt.db-wal`, `jaunt.db-shm` | the SQLite database: users, certificates, nodes, sessions, revocations, audit events, web sessions | yes: API tokens and web session secrets are stored hashed, but the file lists people, nodes and activity |
| `ca/user`, `ca/host`, `ca/internal` | the private CA keys, each encrypted with age (`*.age`), the public keys (`*.pub`) and the internal root certificate (`*.root.der`) | the `.age` files are useless without the age identity |
| `ca/age-identity.txt` | the age identity that decrypts the CA keys, when `ca init --generate-identity` made it. In production it is outside the data directory (`JAUNT_CA_KEY_FILE`) | **yes: with the `.age` files it issues certificates** |
| `recordings/` | the directory store | yes: terminal output |
| `policy/` | policy files, if `policy_dir` is the default | no |

Back up the database with SQLite's online backup, which is safe while the daemon runs, and the other trees by copy:

```sh
sudo install -d -m 0700 -o jauntd -g jauntd /srv/backup
sudo -u jauntd sqlite3 /var/lib/jauntd/jaunt.db ".backup /srv/backup/jaunt.db"
sudo -u jauntd tar -C /var/lib/jauntd -cpf /srv/backup/ca.tar ca
sudo -u jauntd tar -C /var/lib/jauntd -cpf /srv/backup/recordings.tar recordings
```

Keep the age identity in a separate place from the `ca.tar` (a password manager, a sealed secret). Do not copy `jaunt.db` with `cp` while the daemon runs: the write-ahead log would be missed. Copying the whole directory with the daemon stopped is also fine.

**What a lost key means:** without the age identity the CA keys cannot be read, `jauntd` does not start and nothing signs; recover by `ca init` in a clean directory and re-enrolling every node (see the internal CA section). Without `jaunt.db` the keys still work but all state is gone: users, nodes, certificate serials and revocations. Treat it as a new installation: every node enrols again and every user signs in again.

**Restore rehearsal** (done on the test stand; do it on a scratch host, with a copy of the configuration that points to another `data_dir`). It needs the `sqlite3` command-line tool for the database steps here and in the backup above (`apt install sqlite3`, `dnf install sqlite`). If the age identity is not in `ca/age-identity.txt`, export `JAUNT_CA_KEY_FILE` to its path for the `jauntd` commands (`sudo -u jauntd env JAUNT_CA_KEY_FILE=<path> jauntd ...`):

```sh
sudo install -d -m 0700 -o jauntd -g jauntd /srv/restore
sudo -u jauntd sh -c 'cp /srv/backup/jaunt.db /srv/restore/jaunt.db && tar -C /srv/restore -xpf /srv/backup/ca.tar && tar -C /srv/restore -xpf /srv/backup/recordings.tar'
sed 's#/var/lib/jauntd#/srv/restore#' /etc/jaunt/jauntd.yaml | sudo tee /srv/restore.yaml >/dev/null
sudo -u jauntd jauntd ca status --config /srv/restore.yaml
sudo -u jauntd jauntd node list --config /srv/restore.yaml
sudo -u jauntd jauntd recordings verify <session id> --config /srv/restore.yaml
sudo -u jauntd sqlite3 /srv/restore/jaunt.db 'pragma integrity_check;'
```

Expect the keys and trust ids of the backed up system, your nodes, `verified` and `ok`. Remove `/srv/restore` afterwards. To restore for real, stop `jauntd`, put the files back with the same owner and mode (0700 on directories), and start it. Agents reconnect by themselves. What happened after the backup is gone: a user whose certificate was issued after it is refused (`certificate_not_issued`) and signs in again, and a node enrolled after it must enrol again.

## Upgrade and rollback

Order: the control host first, then the nodes, then the laptops. Agents and `jauntd` of adjacent versions work together: the trust protocol has two versions (v1 and v2) and the server serves both, and an agent that meets an old server falls back to v1.

1. Back up (previous section). A backup taken before the upgrade is the only way back.
2. Replace the binary and restart: `sudo install -m 0755 jauntd /usr/local/bin/jauntd && sudo systemctl restart jauntd`. A restart closes live sessions and cuts live recordings; choose a quiet moment. For the container image, change the tag.
3. At start `jauntd` applies the database migrations (`migrate` runs in `jauntd run` and in every `jauntd` subcommand that opens the database). They only go forward; there is no down migration. Check the log for `serving plain http`.
4. Upgrade the agents: replace `/usr/local/bin/jaunt-agent` and `systemctl restart jaunt-agent` (see [install.md](install.md)). The identity under `/var/lib/jaunt` is kept.

**Rollback.** Stop `jauntd`, restore the database from the backup taken before the upgrade, install the old binary, start it. Do not start an older `jauntd` on a database a newer one migrated: it refuses with `cannot migrate the database: migration error: migration 13 was previously applied but is missing in the resolved migrations` (checked on the test stand). The certificate authority directory format does not change between these versions, so the `ca/` tree needs no rollback. Data written by the newer version after the backup (sessions, audit events, nodes enrolled in the meantime) is lost with the restore.

**Do not:** run two `jauntd` processes on one database (a single process is assumed and logged at start); skip versions and then discover a migration problem without a backup.

**Release note (audit of database sessions).** `services[].postgres.audit.max_query_bytes` now accepts at most 8192. An agent that announces more is refused with 422 `invalid_settings` for its whole announcement, so none of its new or changed services reach the approval list until its configuration is lowered.

**Release note (TLS to PostgreSQL).** A `postgres` service must now name `tls.ca_file`: TLS to the database is mandatory and the name in its certificate is always checked. An agent that still announces a `postgres` service with only `tls.server_name` gets 422 `invalid_settings` for its whole announcement from an upgraded control, and its services stay as they were approved before. Add `ca_file` to the agent configuration before upgrading control.

## Limits

Defaults are in [configuration.md](configuration.md#limits). What you see when one is hit:

| Limit | Behaviour | Where to see it |
|---|---|---|
| HTTP rate per address (`limits.http.*`) | HTTP 429 with `Retry-After`, body `too_many_requests` | audit `http.rate_limited` with `endpoint` and `retry_after`; at most one event per endpoint and address per interval, with a `suppressed` count |
| HTTP connections (`max_connections`, `max_connections_per_address`) | the connection is closed | audit `http.connection_limited` with `reason` |
| Enrolment attempts (`http.enroll`, 6 a minute per address after a burst of 60) and code guesses (`http.enrolment_lookup`) | 429 | `http.rate_limited` with `endpoint: enroll` or `enrolment_lookup` |
| Device-code attempts | a lock-out for the address | audit `login.device.code_failed`, `login.device.locked_out` |
| SSH connections per address (`limits.ssh`) | the connection is dropped | audit `gate.limited` with `reason` `rate`, `concurrent` or `table_full` |
| SSH connections that have not authenticated (`ssh_gate.max_unauthenticated`, 512) | refused | `gate.limited` |
| open SSH streams per user and node | 8; the next `ssh` gets `jaunt: too many open sessions` | `gate.forward` with `outcome: limit` |
| handshakes in progress on `agents_listen` per address (`limits.agents`) | the TLS handshake is refused | audit `agent.limited`; with `services.domain` set, `gate.tls.refused` with `reason: limit` instead |
| open pass-through connections to `<cluster>.kube.<services.domain>` per address (`limits.kube`) | the connection is closed before a byte reaches the cluster agent | `gate.tls.refused` with `reason: limit` |
| the services entry on `agents_listen` (with `services.domain`): 1024 handshakes at once, PROXY header in 5 s, ClientHello at most 16 KiB, hello and TLS handshake in 10 s | the connection is closed | `gate.tls.refused` with `reason` `limit`, `proxy_timeout`, `hello_too_large` or `hello_timeout` |
| TLS handshakes the gate terminates on `<services.domain>` (SSH and database or TCP together): 1024 at once, its own budget next to the agents' one | the connection is closed | `gate.tls.refused` with `reason: limit` |
| SSH through `<services.domain>` (ALPN `jaunt-ssh/1`) | the same `limits.ssh` and `ssh_gate.max_unauthenticated` as on `ssh_gate.listen`, shared with it per address | `gate.limited` |
| open Kubernetes streams: 32 per address, 512 per cluster; connections with a PROXY `LOCAL` header (health checks of the proxy) are not counted per address | the connection is closed without a byte, before it reaches the cluster agent | `gate.kube.stream` with `reason` `address_limit` or `cluster_limit` |
| database and TCP connections: 32 per address (counted from before the TLS handshake; PROXY `LOCAL` connections are not counted), 32 per user | the connection is closed | `gate.tls.refused` with `reason: limit` per address; `gate.svc.stream` with `reason: user_limit` per user |
| the inner ClientHello of a database or TCP connection: at most 16 KiB within 10 s after the outer handshake | the connection is closed before control is asked | `gate.svc.stream` with `reason: inner_hello` |
| a Kubernetes, database or TCP stream after one side has closed its direction: the other side has 30 s to finish; client sockets of the gate have TCP keepalive (60 s idle, every 20 s, 3 probes) | both sides are closed and every slot is released | `gate.kube.stream` or `gate.svc.stream` with `reason: half_close_timeout` |
| the gate certificate on `<services.domain>` expired because renewals kept failing | new SSH and database or TCP connections are closed instead of being shown the expired certificate; Kubernetes pass-through is not affected | `gate.tls.refused` with `reason: gate_certificate_expired`; the error log line `the gate tls certificate has expired` |
| API connections of one node (4) and of all nodes (1024) | the extra connection is refused | server log and the agent's log |
| web terminals, SSH and Kubernetes together | `max_per_user` 4, `max_total` 64, 8 tickets per web session | `terminal.denied` or `terminal.kube.denied` with `reason` `limit` or `tickets_full` |
| console and admin reads of resources (fixed), per caller (`web:`, `signed:` or `token:`) and per route: 30 a minute for `GET /v1/web/resources`, `GET /v1/admin/resources`, `GET /v1/admin/pending`, who has access (`/v1/admin/services/{id}/access`, `/v1/admin/nodes/{id}/access`) and `POST /v1/admin/access/preview`; 60 a minute for the other join-token, service-page, service-rejection (`GET /v1/admin/service-rejections`, `DELETE /v1/admin/service-rejections/{id}`), add-config (`/v1/web/add-config`, `/v1/admin/add-config`) and `db-client.pem` routes. A console route and its admin twin count apart | 429 `too_many_requests` with `Retry-After` | the answer only |
| recording memory on the node (`recording.*`) | recording data is dropped and the session is marked incomplete | agent log `agent.ssh.recording_dropped`; session `recording_incomplete: true` |
| Kubernetes, database and TCP connections that reach an agent (fixed in the agent): 64 unfinished TLS handshakes per service, 10 s for the handshake and 10 s more for the first protocol step, 32 connections per user and service, 512 connections per service, 10 s for the answer of control | the stream is closed; a stream that names a service the agent does not serve, or an SNI that does not name that service, is closed before the agent sends a byte | agent log `kube.tls.refused`, `db.tls.refused` or `tcp.tls.refused` with `reason` and `suppressed` (one line per kind and reason a minute) |
| HTTP of a Kubernetes connection on the agent (fixed): request headers at most 64 KiB (HTTP/1.1 head, HTTP/2 header list), 128 concurrent HTTP/2 streams per connection, an idle HTTP/1.1 connection is closed after 60 s, HTTP/2 pings every 30 s with 20 s to answer; 60 s for the response head of the API server, except for watches and `logs --follow` (their head comes with the first event or log line, so they wait without a limit); bodies are streamed with HTTP/2 windows of 128 KiB per stream and no limit on their length (watches and `logs -f` last until the client, the API server or the session ends), but a response the client accepts nothing of for 60 s, and a request body the client stops sending for 60 s while the API server waits, lose that stream; at most 256 requests in flight per user (all connections together) and 128 per connection (a request holds its place until its response body ends); towards the API server at most 16 connections of 100 streams each, with a connection window of 100 x 128 KiB so that stalled streams never block the others of the connection, 60 s to wait for a free stream, 10 s to connect, and no TLS session resumption (every connection checks the API server certificate again). Paths must be canonical: a trailing slash, an empty or dot segment, an encoded slash, backslash or NUL get 400, so clients that ask for `/version/` or `/api/v1/` get 400. A protocol switch (`Upgrade`) is allowed only for exec, attach and port-forward of a pod over HTTP/1.1 (next row); any other gets 403 | a header block over the limit gets 431 (HTTP/2: 431 or the connection is closed); a slow head gets 504; a request that found no free stream to the API server for 60 s gets 503 with `Retry-After: 1`; requests over the per-user or per-connection limit get 429 with `Retry-After: 1`; a client that stops sending its request body for 60 s gets 408; a stalled stream is reset (HTTP/1.1: the connection is closed) and its slot is freed; every refusal is a Kubernetes `Status` | the client's error; agent log `a request to the Kubernetes API server failed; the client got 502` (at most once a minute) |
| TCP sessions on the agent (fixed in the agent): 256 at once per service; 10 s to connect to the address the agent configuration declares for the service (the client never names an address), with `TCP_NODELAY` and TCP keepalive on that connection (60 s idle, every 20 s, 3 probes); a host name in the address is resolved by the system resolver at every connection, so a dead AAAA record can use up the whole 10 s; after 5 failed connections in a row to the address of one service (refused, timed out or unable to set the socket options), its new sessions are refused for 5 s and the next failure starts another 5 s; a service that gets another address in a reload starts again without these failures. Failures are counted when a connection attempt finishes, so up to 256 attempts can already be in flight before the pause starts, and when the pause ends every new session tries to connect again, so a burst of sessions can connect at the same moment; no bytes in either direction for `tcp.idle_timeout_secs` of the service (default 3600, at most 86 400), also after one side has closed its direction; after one side closes its direction the other side has 30 s to finish; data is relayed in 16 KiB pieces and never stored | the session is closed and the agent reports `service_end` (`upstream_error` for a refusal or a failed connection, `idle_timeout`, `closed`); a refused session is closed before the agent connects | audit `tcp.session.end` with `reason` `closed`, `half_close_timeout` (the 30 s after a half-close ran out), `idle_timeout`, `max_duration`, `cancelled`, `upstream_error`, `client_error`, `service_limit` or `upstream_unavailable`, and `bytes_up`, `bytes_down`, `duration_ms` (never the content or the address); agent log `a TCP session was refused before the agent connected to the service` and `connecting to a TCP service failed; the session is closed` (each at most once a minute per service and reason, with `suppressed`) |
| length of one Kubernetes, database or TCP session on the agent: the time control grants, at most 24 hours | when the session is cancelled or reaches its granted time, the agent asks its handler to stop (Kubernetes: running responses, watches included, end cleanly, HTTP/2 gets a GOAWAY and TLS a close_notify) and closes the connection at the latest 1 s later; the end reported to control and the `reason` of `kube.session.end` are the same. The 24-hour cap is a safety backstop in the agent; it does not replace the deadlines control sets and enforces | agent reports `service_end` with `outcome: max_duration` |
| PostgreSQL connections on the agent (fixed): the startup message at most 10 KiB and 64 parameters, sent within the 10 s of the first protocol step (the startup rules refuse earlier: at most 16 parameters and 4096 bytes of them, and a `client_encoding` other than UTF-8); at most one `SSLRequest` and one `GSSENCRequest` before it (each answered `N`: the stream is already encrypted end to end); 10 s to connect to the database and finish TLS, 10 s more for the database to accept the session; a `Query` streams through up to 64 MiB, a `Parse` and the other small messages are read whole up to 1 MiB, `Bind` and `CopyData` stream up to 64 MiB; a dollar-quote tag at most 4096 bytes and a statement or portal name at most 64 KiB; 10 cancel requests a minute per user (then one every 6 s); a cancel that the agent sends itself when it ends a session: 2 s, at most 16 at once per database address, the others wait; the database connection is closed within 5 s after the client leaves | a refused startup message gets `FATAL 08P01`, a denied session `FATAL 28000 access denied`, a database that cannot be reached, does not answer in time or shows an untrusted certificate `FATAL 08006 the Jaunt service is not available`, a database that asks for a password `FATAL 28000` with a hint to configure the `cert` method, a refusal by the database its own SQLSTATE with a generic text; a message over its size, a malformed message, a longer tag or name, or a message out of place ends the session (`client_too_large`, `client_malformed`, `client_unexpected_message`); a client encoding other than UTF-8 reported by the database ends it with `FATAL 08P01` (`client_encoding`); a function call (`F`) gets `ERROR 0A000` and ends the session, so psql's `\lo_import` and the other large object functions of libpq do not work through Jaunt; cancel requests over the limit, for an unknown pair or for a session of another user are dropped without an answer | agent log `the database session cannot start` with the reason; audit `db.protocol_error` (`reason: password_requested` and the protocol problems) and `db.error` |
| recording uploads and sizes on the server (`recordings.*`) | the upload is refused | audit `recording.rejected` with `reason` |
| `kubectl exec`, `attach` and `port-forward` on the agent (fixed): at most 8 per connection (an HTTP/1.1 connection carries one) and 16 at once per user and cluster; each runs on its own HTTP/1.1 connection to the API server, never pooled, relayed with 64 KiB buffers; closed after 1 hour without a byte in either direction (pings count), at the end of `max_duration` and within 1 s when the session is cut; WebSocket subprotocols `v5.channel.k8s.io` and `v4.channel.k8s.io` for exec and attach and `SPDY/3.1+portforward.k8s.io` for port-forward (the older `v4.channel.k8s.io` port-forward of clients other than kubectl is refused; it may be added later); `Sec-WebSocket-Extensions` is removed towards the API server and an answer that picks an extension is refused; 10 s for control to open the child session; the copy of the frames for the recording waits in a queue of 1024 messages and 4 MiB for output and as much again for input; for a recorded exec or attach with a terminal the agent reads the frames of the client the way the API server does (every frame is one message whatever its FIN and RSV bits say, pings and pongs of any length are skipped, a close, an unmasked frame, a frame over 32 MiB and a bad close signal end what the API server reads; this model follows how the Kubernetes apimachinery `wsstream` package and the Go `x/net/websocket` server read frames); without a terminal, and for port-forward, the client frames are passed on without being read | 429 with `Retry-After: 1` over the limits; SPDY exec and attach while recording is required get 403; another subprotocol gets 403; when the recording must be made but the recorder cannot start (no free upload, no memory left, uploads paused) 503 with `Retry-After: 1`, before the API server is contacted; an answer of the API server that cannot be relayed gets 502; refusals of control become 403 (`unknown_parent`, `parent_ended`, `not_kube`), 400 (`invalid`), 429 (`too_many_children`, `rate_limited` with its `Retry-After`) and 502 for anything else; output the recorder cannot keep up with is left out of the recording and the stream is never slowed; in a recorded exec or attach with a terminal, input that must be recorded but cannot be queued, and a client frame the API server would refuse, end the exec with `protocol_error` before the frame is passed on (exec and attach without a terminal are not affected) | the client's error; audit `kube.request` (status 101 for a switch), `kube.exec.start` and `kube.exec.end` (with `recording_incomplete: true` when the recording is not complete at the end of the stream); session `audit_incomplete: true` of the child; agent log `the input of an exec session cannot be recorded the way the API server reads it; the exec is ended` |
| audit events of Kubernetes, database and TCP sessions on the agent (fixed): a queue of 4096 events or 4 MiB, sent in batches of 256 events, 256 KiB or 1 s, whichever comes first; failed sends are repeated with a wait that grows from 1 s to 30 s (a `Retry-After` from control is kept between 1 s and 5 minutes); 2 s for the audit events of a session to reach control before the agent reports the end of the session; a control without the route is asked again after 5 s, then less often up to every 5 minutes, and at every new tunnel connection | a full queue drops noisy events first and lifecycle events only when nothing else is left; the drops are counted per session and reported to control, which marks the session | audit `agent.events.dropped` with `reason: agent_queue`; session `audit_incomplete: true`; agent log `sending audit events to the control plane failed` (at most once a minute) |
| `POST /v1/agent/events` on control (fixed): at most 256 events, 256 drop counts, 16 sessions with an incomplete recording and 256 KiB per request, 50 requests a second per node (checked before the body is parsed and before the database is read), at most 16 `db.query` events per request cut to fit; per session in any hour 10 000 noisy events, 5000 `kube.exec.*` and 20 `db.protocol_error`, one `*.session.start` and one `*.session.end`; per node `*.session.start`/`*.session.end`, other lifecycle events and `session.audit_incomplete`, each with a burst of `min(200, 500, 100 respectively, pool burst / 4)` and a rate of `min(50, 100, 20 a second respectively, pool rate / 2)` (32 each and 50, 50 and 20 a second with the default queue); for all agents together a burst of `max(audit.queue / 4, 64)` (256 by default) refilled at 200 a second, half of it for `*.session.start`/`*.session.end` (100 a second) and half for the other lifecycle events and `session.audit_incomplete` (100 a second); at most 64 new session flags per request | 429 with `Retry-After`; a body over 256 KiB is 413; a batch with more than 256 events, 256 drop counts or 16 sessions with an incomplete recording is 400; a batch that names a session that is not an authorized Kubernetes, database or TCP session of this node is 400 with the offending session ids (at most 64), and nothing of it is written; events over a limit, and events of a session that ended more than 5 minutes ago, are dropped one by one; a session flag over the per-request limit and a `session.audit_incomplete` over its limit wait for the sweep of waiting marks (every 5 seconds, at most 256 flags a pass) | audit `agent.events.refused` and `agent.events.dropped` (each at most once per node, reason and 10 s, with `suppressed`); session `audit_incomplete: true` and one `session.audit_incomplete` |
| `POST /v1/agent/sessions/child` on control, a `kubectl exec` or `attach` inside a Kubernetes session (fixed): 30 requests a second per node after a burst of 60 (checked before the body is parsed and before the database is read), at most 64 live child sessions per Kubernetes session and 512 per node | 429 `rate_limited` with `Retry-After`; 400 `invalid` (bad body, namespace, pod or container name); 404 `unknown_parent` (no such session on this node); 409 `not_kube`, `parent_ended` (also for a revoked user or a Kubernetes session past its time) or `too_many_children` | audit `session.child.refused` with the precise `reason` (at most once per node, reason and 10 s, with `suppressed`) |

Noisy events are the connection-level and flood-driven ones (the `(noisy)` rows in the [Audit](#audit) table). Seventeen of them carry a `suppressed` field: the first occurrence is logged and later ones are counted into it (`recording.rejected`, `login.callback_refused`, `http.rate_limited`, `http.connection_limited`, `http.client_ip_header_ignored`, `gate.limited`, `agent.limited`, `gate.tls.refused`, `gate.kube.stream`, `gate.svc.stream`, `terminal.denied`, `terminal.kube.denied`, `admin.signed_request_refused`, `host_user.refused`, `token.used`, `token.refused` and `agent.events.dropped`, which counts per node and `reason` in 10 s; the critical `agent.events.refused` and `session.child.refused` are held back the same way). `gate.tls.refused` and the refusals in `gate.kube.stream` and `gate.svc.stream` count each `reason` on its own, so a flood of one reason never hides the first event of another; a stream that was opened writes its `closed` event every time. The other thirteen have no such field and are written one by one: `login.device.code_failed`, `gate.connect`, `gate.kube.connect`, `gate.session_refused`, `gate.disconnect`, `agent.rejected`, `join_token.refused`, `service.announce_refused`, `host_user.helper_failed`, `authz.service.deny`, `kube.request`, `db.query` and `db.error`. The three that agents send (`kube.request`, `db.query`, `db.error`) are also bounded per session by the event budget (see [Events of Kubernetes, database and TCP sessions](#events-of-kubernetes-database-and-tcp-sessions)). Noisy events wait in their own queue, a quarter of `audit.queue` (256 with the default of 1024). Critical events have their own queue and are written first, so a flood of noisy events never displaces them. When the noisy queue is full, the newest noisy events are dropped, not the old ones. The daemon logs `the noisy audit queue is full, the newest noisy events were dropped` with the number dropped, at most once a minute, and the daemon log is the only place that says so. `authz.service.deny`, the refusal of a Kubernetes, database or TCP session, is noisy as well and is written one by one without such a field, so when the noisy queue is full some of these refusals are lost from the trail; the sessions that were allowed are written as critical `session.service.*` events.

## Audit

Every event is one JSON object: `v` (schema version, 1), `id`, `type`, `time` (UTC, milliseconds), `actor` (a user id, `node:<node id>`, `system` or `anonymous`), `node`, `session_id`, `policy_hash` where they apply, and `fields`. Events go to stdout (`audit.jsonl`), to the database (`audit.database`) or to both. Under systemd, stdout is in the journal next to the human log (which starts with `{"timestamp"`):

```sh
sudo journalctl -u jauntd -o cat | grep '^{"v":1' | jq -c 'select(.type | startswith("session."))'
```

The console's Audit log page and `GET /v1/admin/audit` (permission `audit.read`, browser session) read the database. Query parameters, each at most once: `type` (a type or a prefix such as `session.`), `actor`, `node` (node id), `session`, `ref` (a reference shown to a user with a refusal: `D-` or `H-` and 8 upper-case hexadecimal digits; it finds every event written since migration 0018 that carries it, otherwise `invalid_ref`; rows written before 0018 are not found by `ref`: they have no reference column, so `H-` references of older `host_user.*` rows are not searchable, and `D-` references did not exist before it), `from` and `to` (RFC 3339 UTC, `from` before `to`), `limit` (default 50, at most 200) and `cursor` (from `next_cursor`). An unknown parameter is an error `unknown_parameter`. The answer is `{"events": [...], "next_cursor": "..."}`.

The 119 types and their fields (generated from `crates/jaunt-audit/src/spec.rs`; text fields are truncated to a fixed length; `email` is never stored):

| Type | Actor | Fields |
|---|---|---|
| `login.started` | anonymous | `login_id` |
| `login.approved` | user | `login_id`, `kind` |
| `login.denied` | anonymous | `login_id`, `reason` |
| `login.finish_failed` | user | `login_id`, `reason` |
| `login.device.started` | anonymous | `login_id`, `ip` |
| `login.device.code_failed` (noisy) | anonymous | `ip` |
| `login.device.locked_out` | anonymous | `ip`, `reason` |
| `login.device.continued` | anonymous | `login_id` |
| `login.web.started` | anonymous | `login_id` |
| `login.web.session_created` | user | `login_id`, `ip`, `expires_at` |
| `login.web.session_ended` | user | `reason` |
| `cert.issued` | user | `login_id`, `serial` |
| `cert.rotated` | system | `not_after` |
| `cert.x509.issued` | user | `serial`, `parent_serial`, `valid_before`, `client_addr`, `origin` (`web` when the server issued the certificate for its own Kubernetes client on behalf of a browser; absent for the CLI) |
| `cert.service.issued` | node | `service_id`, `kind`, `name`, `serial`, `valid_before`; envelope: node |
| `cert.service.refused` | node | `service_id`, `reason`; envelope: node |
| `cert.gate.issued` | system | `serial`, `valid_before` |
| `cert.db_client.issued` | user | `serial`, `db_user`, `valid_before`; envelope: node, session_id |
| `admin.csrf_denied` | user | `reason` |
| `admin.enrolment.looked_up` | user | `outcome`, `enrollment_id` |
| `admin.signed_request` | user | `decision`, `reason`, `serial`, `method`, `path`, `client_addr` |
| `admin.signed_request_refused` (noisy) | anonymous | `reason`, `client_addr`, `suppressed` |
| `authz.deny` | user | `phase`, `reason`, `permission`, `serial`, `node_name`, `login`, `client_addr`; envelope: node, session_id, policy_hash |
| `session.routed` | user | `serial`, `node_name`, `client_addr`; envelope: node, session_id, policy_hash |
| `session.start` | user | `serial`, `login`, `pty`, `port_forwarding`, `record_input`, `max_duration_secs`, `roles`, `client_addr`; envelope: node, session_id, policy_hash |
| `session.end` | user | `serial`, `login`, `exit_status`, `bytes_in`, `bytes_out`, `recording_incomplete`, `outcome`, `late`, `state_before`, `kind`, `service`; envelope: node, session_id |
| `session.end_rejected` | node | `reason`; envelope: node, session_id |
| `session.terminated` | user | `serial`, `reason`, `by`; envelope: node, session_id |
| `authz.service.deny` (noisy) | user | `phase`, `kind`, `service`, `reason`, `serial`, `login`, `db_name`, `client_addr`; envelope: node, session_id, policy_hash |
| `session.service.routed` | user | `kind`, `service`, `serial`, `client_addr`; envelope: node, session_id, policy_hash |
| `session.service.start` | user | `kind`, `service`, `serial`, `roles`, `login`, `db_name`, `users`, `groups`, `record_exec`, `record_input`, `max_duration_secs`, `db_client_serial`, `client_addr`; envelope: node, session_id, policy_hash |
| `session.service.end` | user | `serial`, `kind`, `outcome`, `bytes_in`, `bytes_out`, `late`; envelope: node, session_id |
| `revoke.created` | user | `revocation_id`, `kind`, `subject`, `reason`, `web_sessions_ended`, `api_access_removed` |
| `revoke.removed` | user | `revocation_id`, `kind`, `subject` |
| `gate.connect` (noisy) | anonymous | `client_addr`, `peer_addr`, `proxied` |
| `gate.auth` | user | `outcome`, `reason`, `client_addr`, `serial`, `login` |
| `gate.session_refused` (noisy) | anonymous | `client_addr` |
| `gate.forward` | anonymous | `outcome`, `node`, `client_addr`; envelope: session_id |
| `gate.stream_end` | anonymous | `node`, `client_addr`, `bytes_up`, `bytes_down`, `duration_ms`, `reason`; envelope: session_id |
| `gate.disconnect` (noisy) | anonymous | `client_addr`, `reason` |
| `gate.terminated` | user | `serial`, `reason`, `connections` |
| `agent.connected` | node | `remote_addr`, `alpn`, `replaced`; envelope: node |
| `agent.disconnected` | node | `reason`, `alpn`; envelope: node |
| `agent.rejected` (noisy) | anonymous | `reason`, `remote_addr`; envelope: node |
| `agent.trust.served` | node | `keys`, `trust_id`; envelope: node |
| `node.enroll.requested` | anonymous | `enrollment_id`, `name`, `hostname`, `source_ip`, `source_network`, `agent_version`, `replace` |
| `node.enroll.approved` | user | `enrollment_id`, `name`, `replaced_node_id`; envelope: node |
| `node.enroll.rejected` | user | `enrollment_id`, `name` |
| `node.enroll.expired` | system | `enrollment_id`, `name` |
| `node.enroll.delivered` | node | `enrollment_id`, `name`, `x509_serial`, `ssh_serial`; envelope: node |
| `node.removed` | user | `name`, `reason`; envelope: node |
| `node.cert.renewed` | node | `name`, `x509_serial`, `ssh_serial`, `rotated`; envelope: node |
| `join_token.created` | user | `join_id`, `name`, `name_prefix`, `labels`, `services` (`kubernetes:<name>@<k>=<v>,...` entries separated by `;`, at most 8192 characters, empty when none), `max_uses`, `expires_at`, `allow_replace` |
| `join_token.used` | anonymous | `join_id`, `enrollment_id`, `name`, `uses_left`, `replaced_node_id`, `source_ip`, `source_network`; envelope: node |
| `join_token.refused` (noisy) | anonymous | `reason`, `join_id`, `name`, `source_ip`, `source_network` |
| `token.created` | user | `jat_id`, `name`, `scope`, `cidrs`, `expires_at` |
| `token.revoked` | user | `jat_id`, `name`, `creator` |
| `token.used` (noisy) | user | `jat_id`, `permission`, `decision`, `reason`, `client_addr`, `suppressed` |
| `token.refused` (noisy) | anonymous | `reason`, `client_addr`, `suppressed` |
| `join_token.revoked` | user | `join_id`, `uses_left` |
| `node.ssh_changed` | node | `ssh_enabled`; envelope: node |
| `service.announce_refused` (noisy) | node | `reason`; envelope: node |
| `service.requested` | node | `service_id`, `kind`, `name`, `revision`, `labels`, `change`; envelope: node |
| `service.superseded` | node | `service_id`, `kind`, `name`, `revision`; envelope: node |
| `service.withdrawn` | node | `service_id`, `kind`, `name`, `revision`, `state`; envelope: node |
| `service.reannounced` | node | `service_id`, `kind`, `name`, `revision`, `state`; envelope: node |
| `service.out_of_sync` | node | `service_id`, `kind`, `name`, `revision`; envelope: node |
| `service.in_sync` | node | `service_id`, `kind`, `name`, `revision`; envelope: node |
| `service.approved` | user (`join-token:<id>` when the join token approved it) | `service_id`, `kind`, `name`, `revision`, `labels`, `labels_overridden`, `replaced_id`, `address`, `settings`; envelope: node |
| `service.rejected` | user | `service_id`, `kind`, `name`, `revision`, `address`, `settings`, `rejection_id`, `fingerprint`; envelope: node |
| `service.removed` | user | `service_id`, `kind`, `name`, `revision`; envelope: node |
| `service.rejection_forgotten` | user | `rejection_id`, `kind`, `name`, `fingerprint`, `requested` (the id of the revision it asked for again, absent when the agent no longer announced it); envelope: node |
| `service.rejection_evicted` | user (the administrator whose rejection pushed it out) | `rejection_id`, `kind`, `name`, `fingerprint`, `rejected_at`; envelope: node |
| `recording.completed` | node | `chunks`, `raw_bytes`, `incomplete`, `input_recorded`; envelope: node, session_id |
| `recording.rejected` (noisy) | node | `reason`, `suppressed`; envelope: node, session_id |
| `recording.viewed` | user | `kind`; envelope: session_id |
| `recording.mismatch` | node | `manifest_incomplete`, `session_incomplete`; envelope: node, session_id |
| `policy.reload` | system | `applied`, `error_count`, `error_1`, `error_2`, `error_3`; envelope: policy_hash |
| `login.callback_refused` (noisy) | anonymous | `reason`, `client`, `suppressed` |
| `http.rate_limited` (noisy) | anonymous | `endpoint`, `client`, `retry_after`, `suppressed` |
| `http.connection_limited` (noisy) | anonymous | `peer_addr`, `reason`, `suppressed` |
| `http.client_ip_header_ignored` (noisy) | anonymous | `peer_addr`, `total`, `suppressed` |
| `gate.limited` (noisy) | anonymous | `client`, `reason`, `suppressed` |
| `agent.limited` (noisy) | anonymous | `client`, `reason`, `suppressed` |
| `gate.tls.refused` (noisy) | anonymous | `client` (the address from the PROXY header when there is one, IPv6 per /64), `reason` (`proxy_untrusted`, `proxy_malformed`, `proxy_timeout`, `limit`, `hello_too_large`, `hello_timeout`, `bad_hello`, `no_sni`, `unknown_sni`, `alpn_unsupported`, `unsupported_class`, `client_certificate`, `tls_handshake`, `gate_certificate_expired`), `suppressed` |
| `gate.kube.stream` (noisy) | anonymous | `outcome` (`refused` or `closed`), `reason` (when refused: `address_limit`, `cluster_limit`, `unknown_cluster`, `control_unavailable`, `node_not_connected`, `kind_not_served`, `agent_unavailable`; when closed: `closed`, `failed`, `shutdown`, `aborted`, `half_close_timeout`), `service` (the cluster), `client_addr`, `bytes_up`, `bytes_down`, `duration_ms`, `suppressed` (refusals only, per `reason`); envelope: node, session_id |
| `gate.kube.connect` (noisy) | anonymous | `client_addr` (the browser's address), `peer_addr` (always `in-process`), `service` (the cluster); envelope: node, session_id. Written when a Kubernetes stream that the server opens through the gate inside its own process has reached the cluster agent; its end is the usual `gate.kube.stream`. A refused attempt writes only `gate.kube.stream` with `outcome: refused` |
| `gate.svc.stream` (noisy) | user | `outcome` (`refused` or `closed`), `reason` (when refused: `user_limit`, `inner_hello`, `service_name`, `denied`, `control_unavailable`, `node_not_connected`, `kind_not_served`, `agent_unavailable`; when closed: `closed`, `failed`, `shutdown`, `aborted`, `half_close_timeout`), `kind` (`db` or `tcp`), `service`, `serial`, `client_addr`, `bytes_up`, `bytes_down`, `duration_ms`, `suppressed` (refusals only, per `reason`); envelope: node, session_id |
| `ca.key.added` | user | `kind`, `fp` |
| `ca.key.promoted` | user | `kind`, `fp`, `forced`, `blocked`, `nodes_behind`, `old_unexpired` |
| `ca.key.retired` | user | `kind`, `fp`, `forced`, `blocked`, `old_unexpired`, `nodes_old` |
| `ca.reloaded` | system | `kind`, `trust_id`, `active_fp` |
| `ca.reload.failed` | system | `reason` |
| `terminal.opened` | user | `node`, `login`, `serial`, `client_addr`; envelope: node, session_id |
| `terminal.closed` | user | `reason`, `bytes_in`, `bytes_out`, `duration_ms`, `serial`, `ref`; envelope: node, session_id |
| `terminal.denied` (noisy) | user | `reason`, `node`, `login`, `client_addr`, `suppressed`, `ref` |
| `terminal.kube.opened` | user | `cluster`, `namespace`, `pod`, `container` (absent when none was named), `kube_user` (absent when none was chosen), `serial` (the X.509 certificate), `client_addr`; envelope: node (of the cluster agent), session_id (the parent `k-…` Kubernetes session) |
| `terminal.kube.closed` | user | `reason`, `exit_status` (absent unless the shell reported a code), `bytes_in`, `bytes_out`, `duration_ms`, `serial`, `ref`; envelope: session_id |
| `terminal.kube.denied` (noisy) | user | `reason`, `phase` (`list` for a refused listing; absent for a terminal), `cluster`, `namespace`, `pod`, `container`, `client_addr`, `suppressed`, `ref`; envelope: session_id, only when the refusal came after the server reached the cluster agent |
| `host_user.created` | user | `login`, `uid`, `home`, `groups`, `ref`; envelope: node, session_id |
| `host_user.refused` (noisy) | user | `login`, `reason`, `ref`, `suppressed`; envelope: node, session_id |
| `host_user.helper_failed` (noisy) | user | `login`, `stage`, `exit_status`, `ref`; envelope: node, session_id |
| `kube.session.start` | user | `service`, `user`, `groups`, `client_addr`, `observed_at`; envelope: node, session_id |
| `kube.session.end` | user | `service`, `requests_read`, `requests_write`, `requests_watch`, `requests_exec`, `bytes_up`, `bytes_down`, `reason`, `observed_at`; envelope: node, session_id |
| `kube.request` (noisy) | user | `verb`, `api_group`, `api_version`, `resource`, `subresource`, `namespace`, `name`, `status`, `duration_ms`, `observed_at`; envelope: node, session_id |
| `kube.exec.start` | user | `namespace`, `pod`, `container`, `tty`, `exit_status`, `bytes`, `observed_at`; envelope: node, session_id |
| `kube.exec.end` | user | `namespace`, `pod`, `container`, `tty`, `exit_status`, `bytes`, `recording_incomplete` (only when true), `observed_at`; envelope: node, session_id |
| `db.session.start` | user | `service`, `db_user`, `db_name`, `application_name`, `server`, `observed_at`; envelope: node, session_id |
| `db.query` (noisy) | user | `text` (at most 8 KiB as sent; masked when the statement may carry a credential, see [Databases](#databases-postgresql); `[withheld]` when it looks like a credential; cut to the longest prefix that keeps the stored event within 16 KiB, with `truncated: true`; absent in `digest` mode), `truncated`, `sha256` and `length` (of the full query text; both absent when the statement may carry a credential, and `text` too when such a statement reads differently under `standard_conforming_strings` on and off, or when a statement with bytes from `0x80` up was pipelined), `protocol`, `command`, `observed_at`; envelope: node, session_id |
| `db.error` (noisy) | user | `sqlstate`, `error_message`, `observed_at`; envelope: node, session_id |
| `db.session.end` | user | `service`, `queries`, `errors`, `bytes`, `duration_ms`, `observed_at`; envelope: node, session_id |
| `db.protocol_error` | user | `reason`, `observed_at`; envelope: node, session_id |
| `tcp.session.start` | user | `service`, `client_addr`, `observed_at`; envelope: node, session_id |
| `tcp.session.end` | user | `service`, `bytes_up`, `bytes_down`, `duration_ms`, `reason`, `observed_at`; envelope: node, session_id |
| `agent.events.dropped` (noisy) | node | `count`, `reason` (`invalid`, `budget`, `duplicate`, `node_ceiling`, `agents_ceiling`, `expired` or `agent_queue`), `suppressed`; envelope: node, session_id |
| `agent.events.refused` | node | `reason` (`malformed`, `too_large`, `too_many_events`, `too_many_reports` (more than 256 drop counts or 16 sessions with an incomplete recording), `session_id_shape`, `unknown_session`, `foreign_session`, `ssh_session`, `not_authorized`), `events`, `sessions`, `suppressed`; envelope: node |
| `session.audit_incomplete` | user | `dropped_total`, `reason` (`events_dropped` or `recording_incomplete`, see below); envelope: node, session_id |
| `session.child.created` | user | `parent_session_id`, `kind` (`exec` or `attach`), `service`, `namespace`, `pod`, `container`, `tty`, `record`, `record_input`, `serial`; envelope: node, session_id (the child) |
| `session.child.refused` | node | `reason` (`malformed`, `too_large`, `invalid_parent`, `invalid_name`, `rate_limited`, `unknown_parent`, `foreign_parent`, `not_authorized`, `not_kube`, `nested_parent`, `parent_ended`, `parent_expired`, `revoked`, `parent_cap`, `node_cap`), `parent_session_id`, `suppressed`; envelope: node |

In `session.end` of an SSH session, `exit_status` is absent when the user left before the status reached the agent, and present when the status was already waiting at that time: the agent reads it from the channel output that the user did not read.

### Events of Kubernetes, database and TCP sessions

The agent that serves a Kubernetes cluster, a database or a TCP service sends the events of its sessions (`kube.*`, `db.*`, `tcp.*`) to `POST /v1/agent/events` over its node certificate. Control decides who the event is about: the actor (the user), the node and the session come from the session row, never from the agent, so an agent cannot write an event for another user, another node or an SSH session. A batch that names a session that is unknown, belongs to another node, is an SSH session or was never authorized is refused whole: nothing of it is written, the answer is 400 `{"error": "invalid_session", "sessions": [...]}` with at most 64 of the ids the agent sent, and the agent drops the events of those sessions (it counts them in its own log) and sends the rest again. A session of this node that ended more than 5 minutes ago does not refuse the batch: its events and drop counts are dropped one by one (`agent.events.dropped` with `reason: expired`) and the session is marked.

Within an accepted batch each event is checked on its own: its name must belong to the kind of its session (`kube.*` for a Kubernetes session, and so on), and its fields must be fields of that event with the right type (the actor, the node, the session, `service`, `observed_at` and `policy_hash` cannot be set by the agent). A text of a noisy event that is longer than its limit drops the event; a text of a lifecycle event is cut to its limit instead, so that the start of a session is recorded even when a client sent an over-long name. A text that looks like a credential (a PEM block, `bearer` and a token, an API token of Jaunt) is stored as `[withheld]`, in `db.query` with `sha256` and `truncated` kept; the answer counts these in `withheld`. A `db.query` whose stored form would exceed 16 KiB keeps the longest prefix of its text that fits and gets `truncated: true`; any other event that large is dropped. The answer is `{"accepted": n, "dropped": m, "withheld": k}`; an agent takes a success answer without `accepted` and `dropped` as a bad answer and sends the batch again. The time of the event is the time control received it; `observed_at` is the agent's own time in milliseconds, kept within the start of the session and one minute ahead of control's clock.

`db.query` and `db.error` carry what users typed and what the database answered, so they are written to the trail under the logging target `jaunt::audit::private`. That target only keeps them out of the daemon's own human log, whatever `RUST_LOG` says (span and field filters that would reach it are left out of the filter; such a filter with a comma inside its brackets stops the daemon at start with an error saying that span and field directives for the private audit target are refused). The trail itself is not protected by it: with `audit.jsonl: stdout` (the default) the trail is printed on standard output, so query texts reach the pod log in clear; send the trail to a file or to the database only if the pod log is read by people who must not see queries.

Limits per session in any hour: 10 000 noisy events (`kube.request`, `db.query`, `db.error`), 5000 `kube.exec.start` and `kube.exec.end` together and 20 `db.protocol_error`; `*.session.start` and `*.session.end` are written once each per session, and a repeat is dropped (`reason: duplicate`). Lifecycle events and `session.audit_incomplete` go to the critical audit queue (`audit.queue`, 1024 by default), and all agents together may hand it at most a quarter of that queue at once: the agents' ceiling is `max(audit.queue / 4, 64)` events (256 by default), refilled at 200 a second. The ceiling is split into two pools so that a flood of exec events cannot take the records of sessions: `*.session.start` and `*.session.end` draw from one half (`audit.queue / 8`, 128 by default, refilled at 100 a second), the other lifecycle events and `session.audit_incomplete` from the other half (128 by default, 100 a second); a refusal by a pool is `reason: agents_ceiling`. Per node there are three allowances, so that one user's flood does not take another user's session records and one node does not take a pool: `*.session.start` and `*.session.end`, the other lifecycle events, and `session.audit_incomplete` (`reason: node_ceiling`). Each node allowance has a burst of `min(b, pool burst / 4)` and a rate of `min(r, pool rate / 2)`, where `b` and `r` are 200 and 50 a second for starts and ends, 500 and 100 a second for the other lifecycle events, and 100 and 20 a second for `session.audit_incomplete`, and the pool is the one the allowance draws from. With the default queue every node burst is 32 (a quarter of a pool of 128), starts and ends and the other lifecycle events refill at 50 a second and `session.audit_incomplete` at 20 a second. So one node takes at most a quarter of a pool at once and half of its rate over time: two nodes that flood exec events together still leave the starts and the exec events of a third node passing. An event refused by its node or by its pool takes nothing from the other. The database writer drained about 11 400 events a second in a debug build, so the sustained 200 a second is under 2 % of it. A `db.query` that has to be cut costs control the most work, so at most 16 per request are cut and the rest are dropped as invalid; an event that control has already seen is recognised by its sequence number before any of this work. An hour is counted in whole minutes, so an event is held against the limit for between 3601 and 3660 seconds; each window is 61 counters of two bytes per session and kind.

Events dropped by control or by the agent (its queue was full) are written as `agent.events.dropped`, at most once per node, `reason` and 10 seconds with the rest counted in `suppressed`, and mark the session `audit_incomplete: true` (the admin session list and `GET /v1/admin/sessions/<id>` show it). The flag is set in the session row while the request is handled, for at most 64 sessions per request; the flags of the other sessions of that request are set by the sweep of waiting marks, which runs every 5 seconds and sets at most 256 flags a pass, those waiting longest first (the sweep once a minute sets them too). The first mark of a session also writes one critical `session.audit_incomplete` with the number of events dropped so far, within the allowances above; a mark over them waits for the same 5-second sweep, which writes as many as the allowances let through: with the default queue a node's burst of 32 is full again after 5 seconds, so one node's waiting marks are written 32 every 5 seconds (2560 of them in about 7 minutes). A session that ended more than 61 minutes ago (3660 seconds) gets the flag without the event. Once the session row is marked, later drops do not write to it again.

A recording that the agent knows to be incomplete is not a dropped event, so it is not written as `agent.events.dropped`. The agent names such a session in the optional list `incomplete` of the batch, `[{"session_id": "kx-...", "reason": "recording_incomplete"}]` (at most 16 per batch, the ids checked like those of the drop counts, `recording_incomplete` the only reason so far). A session of another node, an unknown or SSH session refuses the whole batch exactly as it does for an event or a drop count. For a session of this node control marks the session `audit_incomplete: true` and writes `session.audit_incomplete` with `reason: recording_incomplete` and `dropped_total: 0` when nothing was dropped before, through the same flags, allowances and sweeps as a drop; a repeated report of the same session writes nothing more. `reason: events_dropped` means that events were dropped by the agent or by control. The event is written once per session, so the first cause wins: within a batch drops count before incomplete recordings, and a second cause stays visible in `agent.events.dropped` or in `recording_incomplete: true` of `kube.exec.end`.

The list needs no upgrade order. Control answers every accepted batch with `"incomplete_marks": true`; an agent puts sessions in `incomplete` only after such an answer on its current connection to control and forgets it at every new connection of its tunnel. Until the first batch sent on a new connection is accepted (batches go out only when there is something to send, so on a quiet node this can be long after the tunnel connects), and always against an older control that does not send the field, the agent reports an incomplete recording as one dropped event of the session: it is written as `agent.events.dropped` with `reason: agent_queue` and as `session.audit_incomplete` with `reason: events_dropped` (no `reason` from an older control). An older control that is reached without a new connection refuses a batch with the list as `400 {"error": "invalid_request"}`; the agent then sends that batch again without the list once and reports those sessions as dropped events.

Each event carries a sequence number that only grows within its session; the agent starts its numbers from its clock (a thousand per millisecond), so a restarted agent does not reuse one as long as the clock of the host does not go back. Control keeps the highest number it has seen for each session in memory, from the first event until 6 minutes after the session ended, and ignores an event at or below it, so a batch the agent sends again after a lost answer is not written twice. The numbers, the hourly windows and the marks that wait for the sweep are not stored: a restart of control forgets them, so after a restart a batch that was written but not acknowledged can be written a second time, every limit starts again, a waiting flag is not set and a waiting `session.audit_incomplete` is not written (a flag already set in the row stays). An acknowledged event is handed to the audit queue, which is written in the background: if control stops before the queue is written, acknowledged events can be lost (at most once). A batch the agent sends again after a lost answer may repeat its count of dropped events in `agent.events.dropped`; the mark of the session is written once. The numbers and windows are kept for at most 65 536 sessions; when the table is full the least recently used session is forgotten and the daemon log says so. A single stored audit event is limited to 16 KiB; an event over it is not stored, the rest of its batch is, and the daemon log says how many were skipped.

An agent whose control does not have this route (an older version answers 404) logs one warning, counts the events of its sessions per session instead of queueing them, and tries the route again after 5 seconds, then less often up to every 5 minutes, and at every new connection of its tunnel; when control answers, it sends the counts, which mark the sessions. An agent remembers a session that control refused by name for an hour or until the session ends, and drops its events meanwhile. Control does not write these events with an older agent: older agents do not serve Kubernetes, database or TCP sessions.

Each `kubectl exec` and `kubectl attach` is a child session of the Kubernetes session it runs in. The agent asks for it with `POST /v1/agent/sessions/child` (`parent_session_id`, `namespace`, `pod`, `container`, `tty`, `kind`) and control answers `{"session_id": "kx-...", "record": ..., "record_input": ...}`: control makes the id from 128 random bits, the agent never chooses it. Control accepts the request only for a live Kubernetes session of the asking node that is not itself a child, whose user, certificate and node are not revoked and whose time has not run out. The child is a row of its own in the session list with the user, roles and decision of its parent, `target` set to `namespace/pod/container` (cut to 320 characters) and `parent_session_id` naming the parent (both in `GET /v1/admin/sessions` and `GET /v1/admin/sessions/<id>`). Whether it is recorded comes from the grant of the parent (`recordExec`, `recordInput` of the matching roles at the time the parent was opened), the same for `exec` and `attach`; the command line goes only into the recording, never into the request or the row. The agent sends `kube.exec.start` and `kube.exec.end` under the child id, uploads the recording under the child id only when `record` is true (control refuses the upload otherwise, and for any other Kubernetes, database or TCP session; the manifest of a child carries an empty `login`; a child without a terminal takes only a metadata recording with the command, the exit status and the byte counts, and control refuses terminal output for it), and reports the end through `/v1/agent/service/end`. `kube.exec.end` carries `recording_incomplete: true` when the recording was not complete at the end of the stream (frames the recorder could not keep up with, a stream the agent could not read, a recording that failed or was refused while the stream ran); a failure after that, while the recording is still being uploaded, arrives as `session.audit_incomplete` of the child with `reason: recording_incomplete`. Upgrade control before the agents: control refuses an agent event with a field it does not know, so an older control drops a whole `kube.exec.end` that carries `recording_incomplete`. When the parent ends, control ends its live children at once: with the same reason when the parent was cut (revocation, node removal, a policy change, an administrator, its time), and with `parent_ended` when the agent reported the parent's end; the agent's own end report for such a child is still taken once, and a repeat of it changes nothing. Only the parent is named in the order to the agent, which closes the parent's connection and with it the commands in it. An administrator terminates the parent; terminating a child is answered `409 child_session`. A periodic sweep also ends any live child whose parent is no longer live. An agent must tell these refusals from a missing route by the JSON `error` code: control answers `404 {"error": "unknown_parent"}` for a parent it does not know, while a 404 or 405 without that body means that control is older and has no such route. The session store is SQLite only, and the limits on children and the check that the parent is still live rely on SQLite running one write at a time; a PostgreSQL store would need `SELECT ... FOR UPDATE` on the parent row, because under READ COMMITTED two children can pass a limit of one and a child can be inserted under a parent that has just ended.

What is **not** audited: terminal output and keystrokes (that is the recording); individual SFTP file operations; the contents of commands run with `ssh host command` beyond what the metadata recording holds; reads of the console pages other than recordings; and the agent-side events listed under `agent.ssh.*` (they are in the agent's log, not in the server's trail). The `jauntd` subcommands that change state (`revoke`, `node approve`, `node rm`, `join-token create`, `join-token rm`, `ca ...`) are audited; `node list`, `join-token list`, `ca status` and `recordings verify` are not. With `audit.database: false` the console and the API see nothing; with `audit.jsonl: off` the trail exists only in the database, which an administrator with access to the host can alter.

## Databases (PostgreSQL)

The agent logs in to PostgreSQL with a client certificate that control issues for each session: the common name is the database role, it is valid for 5 minutes and signed by the `db-client` authority. Passwords are never used.

**On the database** (once per server):

1. Turn on TLS with a server certificate (`ssl = on`, `ssl_cert_file`, `ssl_key_file`).
2. Put the `db-client` roots into the file named by `ssl_ca_file`: every `<data_dir>/ca/db-client/*.root.der` on the `jauntd` host (not the ones under `retired/`), each converted with `openssl x509 -inform der -in <file>`, one after another in one file. During a rotation of `db-client` both roots are there.
3. In `pg_hba.conf` let the agent in by certificate only from its own address: `hostssl all all <agent address>/32 cert`. No other line may accept this CA, otherwise anyone who can reach the database with a certificate of this authority gets in.
4. Reload PostgreSQL (`SELECT pg_reload_conf()`); `ssl_ca_file` is read only at a reload.

**On the agent**, `postgres.tls.ca_file` names the CA of the database certificate and is required: TLS to the database is mandatory, and the agent trusts this file only, never the system roots. The name in the database certificate is always checked: `server_name` when it is set, otherwise the host part of `address` (a DNS name or an IP address). There is no mode that checks the chain alone, because any holder of a certificate from the same CA could then pose as the database. TLS 1.2 and 1.3 are accepted.

What the agent does with a session: it answers `N` to `SSLRequest` and `GSSENCRequest`, refuses `replication` and any startup parameter outside `application_name`, `client_encoding` (UTF-8 only), `DateStyle`, `TimeZone`, `IntervalStyle`, `extra_float_digits` and `search_path`, logs in as the role and database that control granted, and relays the protocol. It writes `db.query` for every simple query and every `Parse` (the text, at most `max_query_bytes` and never more than 8 KiB, cut on a character boundary, with the SHA-256 and the length of the whole text), `db.error` for every error the database sends (its SQLSTATE and at most 512 bytes of its message), and `db.session.start` and `db.session.end`. Bind values are not written by the agent; the exception is the message of a database error, which can quote a value (`invalid input syntax for type integer: "abc"`). `audit.queries: digest` writes the SHA-256, the length and the command class without the text.

A statement that may carry a credential is written masked, whatever the setting. The agent reads the whole statement, also past the part it keeps, and looks for the words `password`, `sslpassword`, `pgpassword`, `passwd` and `uescape` (in any case, as whole words, also inside strings, quoted names and comments, after decoding the escapes of `E'...'`, `U&'...'` and `U&"..."`, and over the joined value of a string continued on the next line) and for a URI with a password (`scheme://user:secret@host`, also with an empty user). Such a statement is written with every string replaced by `'?'` (also `E'...'`, `U&'...'`, `$tag$...$tag$`, national and bit strings, and a string continued on the next line as one), every comment removed, the token after each of those words replaced by `'?'` whatever it is (a bare word, a number, a quoted name, also an unclosed one; an `=` in between is kept), and the spaces collapsed; it is cut to the usual limit with `truncated`, and has no SHA-256 and no length (both would help to guess a short password). The shape stays visible: `DROP TABLE payments -- password` is written as `DROP TABLE payments`, `ALTER ROLE app PASSWORD hunter2` as `ALTER ROLE app PASSWORD '?'`. Quoted names elsewhere are kept as they are.

The agent splits a statement the way PostgreSQL does: a string followed by spaces, `--` comments and at least one line break and then another quoted part is one string, and the second part is read with the rules of the first (`E'a'` then `'b\' c'` on the next line is one escape string). Two session settings change where a string ends, and a client can change both in the same write as the statement that follows, before the database has confirmed the change:

- `standard_conforming_strings`: with `off`, a backslash before a quote in a plain string does not end it; with `on` it does. The agent reads every statement both ways. When both readings give the same result, the statement is written as above. When they differ and either reading finds one of the words above, only its command class is written, without text, SHA-256 or length, and it counts as one that may carry a credential. When they differ and neither reading finds such a word, the statement is written in full with its SHA-256 and length, like any other (`replace(p, '\', '/')` is such a case).
- `client_encoding`: in Shift JIS, Big5, GBK and GB18030 the second byte of a character can be the byte of a backslash, so a string can end at another place than in UTF-8. The encoding must stay UTF-8: the agent asks the database for `client_encoding=UTF8`, refuses any other value in the startup message, and closes the session (`FATAL 08P01`, `db.protocol_error` with `reason: client_encoding`, `Terminate` to the database) as soon as the database reports another encoding, before it reads the next statement. A statement that contains a byte from `0x80` up and is sent while earlier statements are not yet confirmed by the database (pipelined behind a possible `SET client_encoding`, also after an `Execute` in the same unsynchronised batch) is written with its command class only and counts as one that may carry a credential. A pipelined statement of plain ASCII, and any statement sent after the earlier ones were confirmed, is read normally.

What this does not cover: a credential that a `DO` block or a function puts together at run time (`'pass' || 'word'`, `chr()`); a password whose token after the word `password` is not a single token (`PASSWORD(hunter2)`, `PASSWORD:hunter2`, `PASSWORD -hunter2`, `PASSWORD my secret phrase` written as `PASSWORD '?' secret phrase`, `hunter2.suffix`, `hunter2::text`): PostgreSQL refuses these statements, but the rest of the token stays visible in the trail. The token after such a word is replaced even when it is a keyword: `SELECT password FROM users` is written as `SELECT password '?' users`, and `DROP TABLE password CASCADE` hides `CASCADE`. A dollar-quote tag of 4096 bytes is accepted; a longer one ends the session.

The message of the error that answers a statement that may carry a credential is left out: for a simple query until its `ReadyForQuery`; for `Parse`, `Bind`, `Describe` and `Execute` until the next `ReadyForQuery` after any use of that prepared statement or its portal, named or unnamed. Names count by their first 63 bytes, as PostgreSQL cuts them. The agent remembers up to 1024 names of each kind; past that it treats every `Bind`, `Describe` and `Execute` as such a use until the closed names leave both lists empty. A dollar-quote tag longer than 4096 bytes, and a statement or portal name longer than 64 KiB, end the session (`db.protocol_error` with `reason: client_malformed`) before the statement reaches the database.

A cancel request is passed to the database, over its own TLS connection with the trust of the session, only for a live session of the same user through this agent; anything else is dropped, and the client sees the same closed connection either way. When the session is cancelled or reaches its time limit, the agent sends `Terminate` to the database and closes the connection within 500 ms. A statement still running at that moment is cancelled as well: PostgreSQL reads `Terminate` only between statements and notices a closed connection only when it next reads or writes, so without a cancel a long `UPDATE`, `DELETE` or `COPY` of a revoked user would run to its end.

**Cancel when the agent ends a session.** Whenever the agent ends the session itself (a revoked user or certificate, a session an administrator terminates, the end of the granted time, an agent that stops), it sends a cancel request for the session's backend over a new TLS connection to the same address, with the same CA file and the same name check, at the same time as the `Terminate`. The cancel connection carries no client certificate: PostgreSQL takes a cancel request before authentication, so `pg_hba.conf` does not apply to it, but a connection pooler or proxy in front of the database that demands a client certificate at the TLS level refuses it. The running statement fails, and a transaction in progress (also one that is idle, and a `COPY`) is rolled back when the backend sees the closed connection. The cancel is best effort and bounded: 2 s to connect, finish TLS and send it; at most 16 run at once per database address (up to 64 addresses, the others share one more group of 16) and the others wait their turn, so a node that ends many sessions together does not open a connection for each of them at the same moment and a database that does not answer does not hold back the cancels to another one; the end of the session and its audit never wait for it. A session that ends before the database named its backend (during the startup, or a database that sends no `BackendKeyData`) has nothing to cancel. The agent logs every attempt at `debug` as `agent.db.cancel_on_end` with `outcome` `sent`, `failed` or `skipped`; a failure is also logged at `warn` as `agent.db.cancel_on_end_failed` with a `reason` (`connect`: the address refused the connection; `timeout`: no answer within 2 s; `tls_refused`: the database answered the TLS request with no; `tls_handshake`: TLS failed, for example a certificate that the CA file does not cover; `io`: the connection broke) and `suppressed`, at most once a minute per database address. Neither line ever carries the backend's process id or key. When the cancel fails, the statement runs on to its end.

**What the cancel does not stop.** The cancel stops one statement; it is not a guarantee against a client that wants its work to survive. Measured against PostgreSQL 17:

- two simple queries (`Q`) sent back to back: the first is cancelled, the second runs (with N queries, N-1 run);
- two `Parse`/`Bind`/`Execute`/`Sync` blocks in a row: the second block runs; with one `Sync` for both `Execute`s the rest of the block is discarded;
- an extended block followed by a `Q`: the `Q` runs;
- a PL/pgSQL block that catches `query_canceled` in a loop: it keeps running after the `Terminate` and the close, until the database administrator calls `pg_terminate_backend`;
- a single `Q` with several statements in it is aborted as a whole.

A cancel that reaches the database just before it starts the statement does nothing, and there is no second attempt. A cancel that has not finished when the agent process exits is lost, whether it was still waiting its turn or was connecting. A session that ends on the client's side (the client closes the connection, sends `Terminate`, or its connection breaks) is not cancelled, the same as a direct connection. Removing a node is not a revocation of its users: control drops the node's tunnel right after it orders the sessions to end, so such a session can end as a broken client connection, without a cancel.

What the database administrator can do: set `client_connection_check_interval` (PostgreSQL 14 and later, on Linux) so that a backend notices a closed connection while a statement runs; a client can change this parameter for its own session, so it protects ordinary workloads, not against a determined user. Set `statement_timeout` and `idle_in_transaction_session_timeout` on the roles that Jaunt grants (`ALTER ROLE ... SET ...`). A hard guarantee needs a service role on the database side that ends the backend; that is a separate decision and not part of this version.

The session key stays in memory only; the copy that the TLS library keeps for signing during the session is not wiped when the session ends.

## Troubleshooting

The gate and the agent answer a refusal with a generic text on purpose, so that an attacker learns nothing. The operator finds the cause in the audit trail and the logs.

| What the user sees | Real causes | Where to look |
|---|---|---|
| `channel 0: open failed: connect failed: jaunt: access denied or node unavailable`, or `Received disconnect ... 2222:11: jaunt: access denied or node unavailable` | no role allows this user on this node and login; the user or serial or node is revoked; the node is offline; the name is wrong | audit `authz.deny` (`phase`, `reason`: `policy_denied`, `revoked`, `node_unavailable`, ...), `gate.forward` `outcome` |
| `jaunt: your certificate has expired, run jaunt login` | the user certificate ended | `jaunt login`; `jaunt status` shows the time left |
| `jaunt: too many open sessions` | 8 streams for the same user and node | `gate.forward` `outcome: limit` |
| `Permission denied (publickey).` straight from the gate (no `jaunt:` text) | the certificate is not signed by a trusted user CA, expired, or the key is not the one in the certificate | audit `gate.auth` with `outcome` and `reason` (`untrusted_ca`, `expired`, `plain_key`, ...) |
| `Permission denied (publickey).` after the gate accepted | the **agent** refused. Agent log `agent.ssh.auth` with `reason`: `no_account`, `account_refused` or `account_failed` (account creation, see [Account creation at first login](#account-creation-at-first-login)), `login` (the login does not match `[a-z_][a-z0-9_.-]{0,31}`), `untrusted_ca` (the agent has an old trust set), `policy_denied`, `revoked`, `session_used`, `inner_login` failures `host_key_mismatch`, `refused`, `connect`, or `not_loopback` | `journalctl -u jaunt-agent`; the server's `authz.deny` when the agent asked the server |
| the web terminal shows "Access denied" | same causes as the line above; with `reason=login` in the node log the login has an upper-case letter or a character the agent does not accept | node log `agent.ssh.auth outcome=denied reason=login`; audit `terminal.denied`, `terminal.closed` |
| Console login fails after waiting a long time on the identity provider page | the login state lives 5 minutes; start again | audit `login.callback_refused`, `login.denied` with `reason: request_expired` or `unknown_state` |
| Sign-in is denied right after the provider's page, for a user who can sign in elsewhere | the provider's `email_verified` is not true and `oidc.require_verified_email` is on (the default); or the provider sends no `email`, `sub` or username claim under the configured names | audit `login.denied` with `reason: email_not_verified` or `identity_rejected`; set `oidc.require_verified_email`, `oidc.username_claim` or `oidc.scopes` ([configuration.md](configuration.md#oidc)) |
| Sign-in works but the user has no access, or `{username}` logins are refused | the groups claim is missing (the provider did not release the `groups` scope or uses another claim name), so no group role matches | `oidc.scopes` and `oidc.groups_claim`; the role list in the console under the node's access view |
| `jaunt login` prints an error about the callback or state | the redirect URI at the provider is not exactly `https://<host>/v1/login/callback`; `public_url` differs from the address in the browser | `login.denied`, `login.finish_failed` with `reason` |
| 429 from the console or the CLI | a rate limit | `http.rate_limited` |
| `jauntd` does not start | the message names the key; `cannot set up the identity provider` means the provider was not reachable or the discovery document is wrong; `no age identity for the certificate authorities` means `JAUNT_CA_KEY_FILE` is missing | `journalctl -u jauntd` |
| `jauntd` warns that the data directory or database is accessible by others | file modes | `chmod 0700 /var/lib/jauntd` |
| `jauntd` warns that the policy directory is writable | a ConfigMap mount often is; harmless when the pod is the only writer | |

Enrolment:

| Message | Cause |
|---|---|
| the code is rejected as unknown or expired | the request lives 15 minutes; start `jaunt-agent enroll` again |
| `name_taken` | a node of that name is active. Choose another name, or use `--replace` and approve: the old node is removed. After a join-token enrolment that did not finish, the half-enrolled node holds the name: see [Uses](#uses) |
| the agent refuses the server (pin mismatch) | `--ca-pin` is not the `internal-ca` value of this server; see [Internal CA pin](#internal-ca-pin) |
| `refusing to use the state directory ... it exists, is not empty and has no inner-ca.pub` from `install` | `install` ran after `enroll`; run `install` first |
| 429 on enrol | a rate limit |
| `the server refused the join token: it is unknown, expired, used up or revoked, or it does not allow this name, these labels or --replace` | the one answer the agent gets for every join-token refusal. Where to look: audit `join_token.refused` with `reason` `malformed`, `unknown`, `revoked`, `expired`, `used_up`, `name_mismatch`, `label_mismatch` or `replace_not_allowed`; the table in [When a token is refused](#when-a-token-is-refused) |
| `cannot use the join token file: ...` | the agent checked the file before it sent anything: `cannot open`, `is a symbolic link`, `is not a regular file`, `is not owned by the user running the agent`, `has mode 0644; it must be 0600 or stricter`, `does not hold a join token` (also for a file over 4 KiB). Where to look: the file rules in [Put the token on the node](#2-put-the-token-on-the-node); under `sudo` the owner must be root |
| the agent cannot connect with TLS errors | `agent_endpoint` host does not resolve to the control host from the node, or port 8444 is blocked, or a load balancer terminates TLS (it must pass it through) |

Agent log lines (structured JSON; `target` `jaunt::agent`):

| Line | Meaning |
|---|---|
| `the agent now accepts SSH sessions` | the trust set and the host certificate are loaded |
| `loaded the user CA trust set` | the agent read the server's trust set (after `add-next`, `retire`, start) |
| `loading the user CA trust set failed; the previous set stays in use` | the API was not reachable; the agent retries with backoff |
| `reloading the user CA trust set after a refused certificate failed` | a user presented a certificate of a CA the agent does not know (the "wake" on `untrusted_ca`) and the reload failed |
| `agent.ssh.refused` `reason=trust_not_loaded` or `host_certificate_not_loaded` | a stream arrived before the agent was ready; transient |
| `agent.clock_skew` | the node clock differs from the server's by more than a minute: fix time synchronisation; certificates are refused as not yet valid or expired |
| `the server no longer knows this node (node_removed)` | the node was removed or revoked; enrol again |
| `agent.ssh.auth`, `agent.ssh.end`, `agent.ssh.recording_*` | one per session; `end` has `reason` (`unauthenticated`, ...) |
| `kube.tls.refused`, `db.tls.refused`, `tcp.tls.refused` (target `jaunt::audit`) | the agent closed a Kubernetes, database or TCP connection before it asked control. `reason`: `unknown_service` or `not_served` (the service is not approved for this node, or the agent has no handler for its kind), `sni_mismatch` or `no_sni` (the TLS server name is not `<service>.<kube\|db\|tcp>.<services.domain>` of the service in the stream), `certificate_unavailable` (control did not issue the server certificate of the service), `handshake_limit`, `service_limit`, `user_limit`, `handshake_timeout`, `no_certificate`, `no_trust` (no user X.509 roots are loaded), `untrusted` (another CA, a node certificate), `expired`, `not_yet_valid` (more than 60 s ahead of the node clock), `user_uri`, `key_type`, `not_client_auth`, `serial`, `malformed`, `not_tls`, `handshake_failed`. `suppressed` counts the same kind and reason held back during the last minute |
| `no user X.509 roots are loaded` | the control plane serves no user X.509 roots (or is older than the third trust version): every Kubernetes, database and TCP client certificate is refused; logged at most once a minute. Roots that have already expired are not loaded. If a control plane that served the third trust version stops serving it, the agent drops its user X.509 roots at the next read and asks for the third version again after each reconnection |
| `the approved services of this node changed` | the agent read `GET /v1/agent/services` (when its tunnel connects, after each accepted announcement and about once a minute) or reloaded its configuration, and now serves the listed Kubernetes, database and TCP services that it declares and has a handler for; `served` lists the stream kinds the tunnel accepts |
| `agent.config.reloaded` | `systemctl reload jaunt-agent` applied the services of the configuration; `added`, `removed` and `changed` list them as `<kind>/<name>`. A removed service takes no new connection, its open sessions run to their end. See [Reloading the configuration](configuration.md#reloading-the-configuration) |
| `agent.config.restart_needed` | the configuration changed keys that apply only at a restart (`fields`: `state_dir`, `log_level`, `inner`, `recording`, `host_users`, `ssh.enabled`, `state`); the services were applied all the same |
| `agent.config.reload_failed` | a reload changed nothing. `reason`: `missing` (the file is gone), `empty` (the file holds nothing while services are in use; write `services: []` to remove them all), `unreadable`, `parse` (with `line` and `column`), `invalid` or `services` (with `error`), `needs_restart` (a kind of service that the running set does not have and the agent has no handler for, in `kinds`; restart the agent), `task` |
| `the control plane does not list the approved services of nodes` | the server is older than the agent; the agent serves SSH only and asks again when its tunnel reconnects |
| `reading the approved services of this node failed` | the agent keeps the set it read last and tries again about a minute later |
| `obtaining the server certificate of a service failed` | control did not issue the certificate of an approved service; the agent keeps the previous certificate until it expires and retries with backoff (5 s up to 10 minutes) |
| `a TCP session was refused before the agent connected to the service` | `reason` `service_limit` (256 sessions of the service are open) or `upstream_unavailable` (the last 5 connections to the address failed; new sessions wait 5 s); `suppressed` counts the refusals of the same service and reason held back during the last minute |
| `connecting to a TCP service failed; the session is closed` | the address declared for the service did not answer: `stage` `connect` (with `error_kind`, for example `connection refused`), `connect_timeout` (10 s) or `socket_options` (`TCP_NODELAY` or keepalive could not be set); `failures` counts the failures in a row and `paused` says whether new sessions now wait 5 s; at most one line a minute per service, `suppressed` counts the rest; the address itself is not logged, look it up in the agent configuration by `service` |
| `a TCP session names a service that has no address in the agent configuration; the session is closed` | control routed a session of a TCP service that this agent does not declare with an address; it should not happen, report it; at most one line a minute, `suppressed` counts the rest |
| `a TCP session ended` (debug) | one per session with `reason`, `bytes_up`, `bytes_down` and `duration_ms` |
| `a request to the Kubernetes API server failed; the client got 502` | the agent could not reach the API server of its cluster. `kind`: `connect` (no TCP connection), `connect_timeout` (10 s), `handshake` (TLS failed, for example the API server certificate is not signed by the CA in `ca.crt`, or it offers no HTTP/2 in ALPN and refuses the handshake), `not_http2` (the API server agreed to no application protocol), `http2`, `tls_config`, `ca_read` or `ca_empty` (the CA file of the service account cannot be read or holds no usable certificate), `request` (the request failed after it was sent), `pool_full` or `pool_closed` (no connection to the API server could be used; should not happen). At most once a minute, with `suppressed`; the client sees only a generic 502 `Status` |
| `reading the service account token for the Kubernetes API server failed` | the token file of the service account cannot be read, is empty or holds bytes that cannot be sent in a header. The agent keeps using the token it read last (requests get 502 if it never read one). The file is looked at no more than once a second, read again whenever its size or modification time changes and at least every 60 s. At most once a minute, with `suppressed` and `kept_previous`. The token stays in memory as the header the agent sends; that copy is not wiped |
| `reading the CA file of the Kubernetes API server failed; new connections keep the CA read before` | `ca.crt` changed but cannot be read or holds no usable certificate. The CA file is read again when its size or modification time changes, at the next new connection to the API server; open connections are not affected. Certificates in it that cannot be parsed are skipped (`some certificates in the CA file of the Kubernetes API server cannot be used`) as long as one is usable |
| `the access decision of a Kubernetes session cannot be applied; every request of the connection is refused` (error) | control allowed a Kubernetes session with a user or group that is not a plain Kubernetes name, starts with `system:`, more than 64 users or 64 groups, or no user. Every request of the connection gets 403 and nothing reaches the cluster. `reason`: `no_user`, `invalid_user`, `too_many_users`, `system_user`, `invalid_group`, `system_group`, `too_many_groups`, `invalid_session` |

Clock skew: certificates start two minutes in the past and end at their time; a node or laptop clock more than a couple of minutes off produces `not_yet_valid` or `expired` refusals. DNS: the console name, `agent_endpoint` and the gate name must resolve from where they are used. Node names (`<node>.<ssh_suffix>`) are resolved by the gate and need no DNS record.

Noise that is harmless: `gate.disconnect` with `reason: handshake_failed` appears for every TCP health check of the SSH gate port (a load balancer that opens the port and closes it without an SSH handshake). It is in the trail as a noisy event; filter it out. A `curl: (7) Failed to connect` line from a health probe during start is expected until `jauntd` listens.

## Web terminal

The console opens a shell in the browser. The browser never talks to the node: the server runs an SSH client for it through its own gate and the node's agent, so the session is authorised, recorded and audited like one from a laptop. The server sees the terminal bytes in clear text (the end-to-end property of the SSH path does not hold for the browser terminal; see [security.md](security.md)).

How it starts: the page asks for a ticket, then opens a WebSocket.

| Step | Detail |
|---|---|
| ticket | `POST /v1/web/terminal/ticket` with the session cookie and the CSRF header, body `{"node": "web-01", "login": "deploy"}`; answer `{"ticket": "...", "expires_in": 30}`. 403 `denied` if policy does not allow; 429 `limit` when the ticket table is full |
| connect | `GET /v1/web/terminal?node=web-01&login=deploy&cols=120&rows=30` as a WebSocket. Offered subprotocols: `jaunt-terminal.v1` and `jaunt-ticket.<ticket>`. The `Origin` must equal `public_url`. Columns up to 500, rows up to 200 |
| targets | `GET /v1/web/terminal/targets` lists the nodes and logins the user may open |
| frames | binary frames carry terminal bytes both ways, at most 64 KiB each. Text frames are JSON: from the browser `{"t":"resize","cols":N,"rows":N}` and `{"t":"ping"}`; from the server `{"t":"ready","session_id":"..."}`, `{"t":"exit","status":N,"signal":"..."}`, `{"t":"error","code":"..."}` and `{"t":"pong"}` |

Close codes: 1000 normal end (the shell exited, the user closed it); 1001 the server is shutting down; 1008 policy (denied, limit, session time limit, web session ended, bad message); 1009 message too big; 1011 unavailable (the connection to the node was lost, or the terminal stopped making progress for 60 seconds); 4001 revoked; 4002 idle timeout.

The terminal logs in to the node with a web certificate that the server signs for 120 seconds; it is used once at the start, and the session is not cut when it expires. The audit trail has `terminal.opened`, `terminal.closed` (with `reason`: `exit`, `client_closed`, `revoked`, `idle_timeout`, `max_duration`, `web_session_ended`, `unavailable`, `wedged`, `dead_peer`, `shutdown`, `limit`, `malformed`, `too_big`, `denied`) and `terminal.denied`.

A terminal ends when: the shell exits; the user closes the tab (the server notices a dead browser after 60 seconds without an answer to its pings); there is no input and no output for `web_terminal.idle_timeout_secs` (30 minutes); the session reaches its time limit of 12 hours; the user is revoked (4001, within about a second); the web session ends because the user signed out or the 8 hour cookie expired (1008); `jauntd` restarts. A browser that signs out on one `jauntd` instance and keeps a terminal on another is noticed within 60 seconds. Open terminals per user and in all are limited (see Limits).

Behind a reverse proxy the WebSocket upgrade and a read timeout of more than a minute must be allowed (the server sends a ping every 20 seconds), and the proxy must pass the `Origin` header and the `Sec-WebSocket-Protocol` header as one line.

### Kubernetes

The console also opens a shell in a pod of a cluster whose agent serves Kubernetes. The browser holds no key and no certificate: for every terminal the server makes a key in its memory, signs a web SSH certificate for the user and an X.509 certificate under it (both for at most 120 seconds), and reaches the cluster agent through the gate inside its own process. The agent checks the certificate, asks control and impersonates the user exactly as for `kubectl` from a laptop, so Kubernetes RBAC decides what the user may do in the pod, and the agent records the exec (see [What is recorded](#what-is-recorded)). The server sees the terminal bytes in clear text, as for the SSH terminal.

What it needs:

- `web_terminal.kube` on (see [configuration.md](configuration.md#web_terminal)): it is on by default when the web terminal is on and `services.domain` is set. When it is off every `/v1/web/kube/` route answers 404, which is how the console knows to hide it.
- A Kubernetes API server 1.30 or newer. The server speaks the WebSocket exec protocol `v5.channel.k8s.io`; an older API server refuses the WebSocket upgrade with 403, which the browser sees as `cluster_denied` like any other refusal to start the exec. Use `kubectl` for such clusters: there is no bridge to the older SPDY protocol.
- A policy role that gives the user the cluster, and Kubernetes RBAC that lets the impersonated user `create` on `pods/exec` in the namespace.
- `/bin/sh` in the container. The command is fixed and cannot be changed from the browser: `/bin/sh -c 'if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh'`, with a terminal (`tty=true`), standard input and standard output (standard error is merged into the terminal). A container without `/bin/sh` ends with `exec_failed`.

How it starts, the same two steps as the SSH terminal:

| Step | Detail |
|---|---|
| ticket | `POST /v1/web/kube/ticket` with the session cookie and the CSRF header; body `{"cluster": "prod-eu", "namespace": "shop", "pod": "api-7c9d8f-x2kq", "container": "app", "user": "edit"}`. `container` and `user` may be left out (absent or `null`), never empty. Without `container` the API server picks the only container of the pod; a pod with several containers then refuses the exec (`exec_failed`). `user` is the Kubernetes user to act as: it must be one of the users the policy gives on that cluster, and may be left out only when the policy gives exactly one. The answer is `{"ticket": "...", "expires_in": 30}` |
| connect | `GET /v1/web/kube/terminal?cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=edit&cols=120&rows=30` as a WebSocket. Every parameter at most once and no other parameter; `container` and `user` exactly as in the ticket (both absent when the ticket had none). Offered subprotocols, on one header line: `jaunt-terminal.v1` and `jaunt-ticket.<ticket>` (43 characters); the server picks `jaunt-terminal.v1`. The `Origin` must equal `public_url`. Columns 1 to 500, rows 1 to 200 |

Names follow the Kubernetes grammar and are checked on the server before anything else: `cluster` a service name (lower-case letters, digits and `-`, at most 63), `namespace` a DNS label (at most 63), `pod` a DNS subdomain (at most 253), `container` a DNS label (at most 63), `user` letters, digits and `. _ @ : + = -`, not starting with `-`, at most 253.

Answers before the WebSocket starts (JSON `{"error": "..."}`; `ref` is a `D-` reference of the `terminal.kube.denied` event when there is one):

| Status | `error` | When |
|---|---|---|
| 404 | `not_found` | the feature is off (ticket and connect), for a request that carries a valid session |
| 401 | | no valid session cookie on the ticket (`POST`): the console's session check comes first, so this is the answer even when the feature is off, as on the SSH ticket route |
| 403 | `forbidden` | connect: the `Origin` is not `public_url`; ticket: the CSRF header is missing or wrong |
| 400 | `invalid_request` | a name outside the grammar, an unknown field or parameter, a parameter given twice, a size out of bounds, the subprotocols are not exactly the terminal protocol and at most one ticket on one header line |
| 403 | `denied`, `ref` | the policy does not give the cluster or the Kubernetes user, the cluster is not approved or not served, or (connect) the ticket is missing, unknown, used, expired, of another web session or for another cluster, namespace, pod, container or user. One text for every refusal on purpose |
| 429 | `limit`, `open`, `max`, `ref` | ticket: the user already has `max_per_user` terminals open, SSH and Kubernetes together |
| 429 | `limit`, `ref` | ticket: the table of unused tickets is full |
| 429 | `too_many_requests` | the request rate of the `http.web_terminal` class, with `Retry-After` |
| 405 / 400 | | connect: not a `GET`, or not a WebSocket request; ticket: any method but `POST` gets 405, as on the SSH ticket route |

Messages after the WebSocket starts. Binary messages carry terminal bytes both ways, at most 64 KiB each; what the pod prints arrives byte for byte, escape sequences included, so the page must render it with a terminal emulator and never as HTML. An empty binary message from the browser is ignored. Text messages are JSON objects:

| From | Message | Meaning |
|---|---|---|
| browser | `{"t":"resize","cols":N,"rows":N}` | a new size, 1 to 500 by 1 to 200; resizes are merged and sent to the pod at most every 100 ms |
| browser | `{"t":"ping"}` | the server answers `{"t":"pong"}` |
| browser | `{"t":"active"}` | the user is present; resets the idle timer at most once in 10 s |
| server | `{"t":"progress","stage":"node"}` | the server reached the cluster agent |
| server | `{"t":"progress","stage":"shell"}` | the API server started the exec |
| server | `{"t":"ready","session_id":"k-…","account_created":false,"recording":"full"}` | the terminal is open. `session_id` is the Kubernetes session (`k-` and 32 hexadecimal digits); the exec inside it is a child session whose `parent_session_id` is this id. `recording` is `full` (input and output), `output` or `off`, as the policy decided for this session; it is optional: when the server could not read the session it leaves the field out rather than guess, and the page then shows no recording state. No `home` field |
| server | `{"t":"pong"}` | the answer to a ping; no `node_ms` |
| server | `{"t":"idle","seconds_left":N}` | the terminal closes for inactivity in N seconds unless the user types or the page sends `active` |
| server | `{"t":"exit","status":N,"signal":null}` | the shell ended with exit code N (0 to 255); `status` is `null` when the API server ended the exec without a usable code. `signal` is always `null` |
| server | `{"t":"error","code":"...","ref":"D-..."}` | why the terminal ends; `ref` is present for the codes of the table below that have one in the audit trail |

Input sent before `ready` is kept and reaches the pod after the first resize, which carries the size of the connect request; more than 64 KiB of it closes the terminal with 1008. The texts of the Kubernetes `Status` objects (`message`, `reason`, `details`) never reach the browser or the audit trail: only the codes below do.

How a terminal ends:

| End | Close code | `error` | `reason` in the audit |
|---|---|---|---|
| the shell exited; also when the cluster cuts the connection after the exit code, or sends nothing more for 2 s after it | 1000 | none, after `exit` with the code | `exit` |
| the API server ended the exec without a usable exit code | 1000 | none, after `exit` with `status: null` | `exit` |
| the user closed the terminal | 1000 | none | `client_closed` |
| the shell could not start (a failure status, for example no `/bin/sh`), or the API server answered 400 (for example a pod with several containers and none named) | 1011 | `exec_failed` | `exec_failed` |
| the cluster or its agent refused to start the exec with 403: Kubernetes RBAC on `pods/exec`, an API server older than 1.30, or a refusal of the cluster agent itself (the Kubernetes session ended or was revoked, the Kubernetes user is not one the policy gives, the access decision cannot be applied). The server never reads the text of the answer, so it cannot tell these apart | 1008 | `cluster_denied` | `cluster_denied` |
| the API server answered 404: the pod or the container is gone | 1008 | `not_found` | `not_found` |
| too many attempts: the API server answered 429, the gate's stream limits for the browser's address or the cluster, or the 10 X.509 certificates a minute per user (shared with the CLI) | 1008 | `too_many_requests` | `api_limit`, `address_limit`, `cluster_limit` or `x509_limit` |
| Jaunt refused: the gate does not know the cluster any more, or the cluster agent refused the certificate (the policy, a revoked certificate) | 1008 | `denied` | `denied` |
| the user already has `max_per_user` terminals, or all `max_total` are open | 1008 | `limit` | `limit` |
| the session reached its time limit, or the web session ended (sign-out, expiry) | 1008 | `timeout` | `max_duration`, `web_session_ended` |
| a malformed text message from the browser | 1008 | none | `malformed` |
| a message over 64 KiB from the browser | 1009 | none | `too_big` |
| the cluster agent or the API server cannot be reached, the connection was lost without a close or failed while the server wrote to it, another API status, or the cluster broke the exec protocol | 1011 | `unavailable` | `unavailable` or, before `ready`, the step that failed: `not_configured`, `issuance`, `node_not_connected`, `agent_unavailable`, `control_unavailable`, `tls`, `dial_timeout`, `serial`, `exec_path`, `exec_request`, `exec_connection`, `exec_unanswered`, `exec_refused`, `exec_switch`, `exec_timeout`, `exec_resize`; `node_violation` when the cluster broke the protocol, including a switch answer outside the WebSocket rules (`exec_answer` in the server log) |
| the user, a certificate of the terminal or the node of the cluster agent was revoked | 4001 | `revoked` | `revoked` |
| no input and no output for `web_terminal.idle_timeout_secs` | 4002 | `timeout` | `idle_timeout` |
| bytes waited 60 s without progress | 4003 | `stalled` | `wedged` |
| an administrator terminated the session | 4004 | `terminated` | `terminated` |
| `jauntd` is shutting down | 1001 | `unavailable` | `shutdown` |
| the browser did not answer a ping for 60 s | none, the connection is dropped | none | `dead_peer` |

Because the server never reads the text of a refusal, the console's message for `cluster_denied` must not blame Kubernetes RBAC alone: it says that the cluster or its agent refused to start the shell, and points to `kubectl auth can-i create pods/exec`, the cluster version and the user's Jaunt access as the things to check.

The audit trail has `terminal.kube.opened` and `terminal.kube.closed` for a terminal that became ready, and `terminal.kube.denied` (noisy, a few per user and then counted in `suppressed`) for every refusal of a ticket, of a connect and of a terminal that ended before `ready`. A `terminal.kube.denied` written after the server reached the cluster agent (for example `cluster_denied`, `not_found`, `exec_failed`, `exec_timeout`) carries the `k-…` session in its envelope; the refusals before that have no session. The `reason` of a refused ticket or connect is `denied` (the policy), `cluster_gone` (no approved, served cluster of that name), `kube_user` (a Kubernetes user the policy does not give, or none named while it gives several), `ticket_missing`, `ticket_unknown`, `ticket_expired`, `ticket_foreign`, `ticket_other_target`, `limit` or `tickets_full`; a terminal that ended before `ready` carries the `reason` of the table above. `terminal.kube.opened` and `terminal.kube.closed` always carry the `k-…` session, which also links them to `kube.session.start` and `kube.session.end` of the agent (with `origin: web` in the session) and to the child session of the exec with its `kube.exec.start`, `kube.exec.end` and recording. Neither the key, the certificates, the ticket, the cookie, the terminal bytes, the bodies of the API server nor the `Impersonate-*` headers are ever logged.

Limits and revocation. Kubernetes terminals count in the same limits as SSH terminals: `web_terminal.max_per_user` and `web_terminal.max_total` together, the same idle timeout, 8 unused tickets per web session, the `http.web_terminal` request class for the ticket and the connect. The session time limit is the one control set for the Kubernetes session (12 hours). The server keeps about 2 MiB per terminal at most: it stops reading the pod while the browser does not keep up and stops reading the browser while the pod does not. Revoking the user, the web SSH certificate or the X.509 certificate of a terminal, or the node of the cluster agent, closes it with 4001 within about a second; terminating its `k-…` session from the console closes it with 4004. The agent also cuts the Kubernetes session on its side.

#### Choosing a cluster, a namespace and a pod

The console lists what the user may reach before a shell is opened. The cluster is chosen by Jaunt policy; namespaces and pods are listed by the cluster itself, as the user: the server connects to the cluster agent exactly as `kubectl` would for that person (a fresh key and a web certificate of 120 seconds with an X.509 child, one Kubernetes session marked `origin = web`), so the cluster's RBAC decides what is shown.

| Route | Detail |
|---|---|
| `GET /v1/web/kube/clusters` | policy only, nothing is connected: the approved `kubernetes` services the user may reach, sorted by name, at most 1000. Each entry: `{"cluster": "prod-eu", "labels": {"env": "prod"}, "connected": true, "users": ["alice@example.com"], "recording": "full"}`; `users` are the Kubernetes users policy allows; `recording` is `full` (exec input and output), `output` or `off` |
| `POST /v1/web/kube/namespaces` | CSRF header required; body `{"cluster": "prod-eu", "user": "app"}`, `user` optional. One connection, two requests: `GET /api/v1/namespaces?limit=500`, then `GET /version` on the same connection. Answer `{"exec_supported": true, "namespaces": ["default", "team-a"], "truncated": false}` |
| `POST /v1/web/kube/pods` | CSRF header required; body `{"cluster": "prod-eu", "namespace": "team-a", "user": "app"}`. One request: `GET /api/v1/namespaces/team-a/pods?limit=200&fieldSelector=status.phase%3DRunning`. Answer `{"pods": [{"name": "api-7c9d8f-x2kq", "containers": [{"name": "app", "running": true}]}], "truncated": false}` |

- Jaunt policy is checked first, on the service the gate would route to (the first one with a connected agent, in the order of approval, when several agents serve the same cluster name). A user who may not reach the cluster gets 403 `denied` and no certificate is issued; a name that is not an approved cluster gets the same 403 `denied`, so names cannot be probed. Only an approved cluster the user may reach whose agent is not connected gets 503 `unavailable`.
- `user` must be one of the users policy gives for the cluster. When policy gives several, it is required (400 `invalid_request` without it); a name outside the list is 403 `denied`. It is sent as `Impersonate-User` only when given. Groups are never sent: the agent applies every group policy allows.
- `exec_supported` is `true` only when `/version` answers 200 with major `1` and minor `30` or later (`30+` counts); anything else is `false` without failing the call: another status, a body over 64 KiB or one that cannot be read, or a namespaces answer that leaves the connection unusable for the second request (too large, or closed by the cluster). The console then says to use `kubectl` (older clusters have no WebSocket exec).
- `namespaces` or `pods` is `null` when the cluster answers 403 (RBAC does not let the user list them); the console then asks for the name instead.
- Bounds: at most 500 namespaces, 200 pods and 32 containers per pod; more, or a `continue` token from the cluster, gives `truncated: true`. The answer of the cluster is read as a stream up to 2 MiB for namespaces and 4 MiB for pods; past that the read stops and the answer is `null` with `too_large: true`. Each call has 15 seconds in all; past that the answer is 503 `{"error":"unavailable"}`.
- Names that are not Kubernetes names (upper case, control characters, longer than allowed, paths) are left out; terminating pods, init containers and ephemeral containers are not listed. Pods and containers are listed once each, sorted by name.
- At most 2 listings run at once per user and 16 in all; more is 429 `limit`. The routes are in the `web_terminal` class of the HTTP rate limits. Each call issues certificates under the same limit of 10 X.509 certificates a minute per user as the command line; past it the answer is 429 `too_many_requests` with `retry_after` in seconds and a `Retry-After` header.
- When the gate is over its limit of Kubernetes streams for the browser's address or for the cluster, the answer is 429 `too_many_requests` without `retry_after`. When the cluster agent refuses the connection (a TLS alert about the certificate, or the stream closed before any answer) the answer is 403 `denied`; other failures are 503 `unavailable`. Error answers never carry details from the cluster.
- The browser gets only the fields above. The answer of the cluster is never forwarded and never logged: labels, annotations, environment variables, status messages and everything else in it stay in the server's parser, and the key and certificates never leave the server.
- Refusals are written as `terminal.kube.denied` with `phase: list` and `reason` `denied`, `user_not_allowed`, `revoked`, `limit`, `too_many_requests`, `gate_limit` or `denied_by_agent` (at most a few per user, then counted in `suppressed`). A successful listing writes no control event of its own: it shows as a short Kubernetes session with `origin = web`, with `cert.x509.issued` (`origin: web`) before it.
- When the browser goes away, `jauntd` stops or a listing fails, the connection to the cluster is dropped at once; after a successful listing it is closed with a TLS `close_notify`, within at most 1 second past the 15 seconds.
- With the web terminal off, or without `services.domain`, every `/v1/web/kube/*` route answers 404, so the console hides the Kubernetes entry.

#### Open a terminal in a pod from the console

In the console, open the Connect menu of a Kubernetes cluster, on the Resources list or on the cluster page, and choose "Open a terminal in a pod…". The Terminal page (`#/terminal?cluster=NAME`) walks through the cluster, the Kubernetes user (only when the policy gives several), the namespace, the pod and the container, then opens the shell as a tab next to the SSH terminals. New terminal in the Terminal workspace has the same picker behind its Server / Kubernetes pod switch. What it needs: the web terminal on with `web_terminal.kube` (otherwise the entry is hidden), a Kubernetes API server 1.30 or newer, a policy role that gives the cluster, and Kubernetes RBAC for `create` on `pods/exec` (see [Kubernetes](#kubernetes) above). The picker shows whether the session is recorded, as the cluster's `recording` says. Every list it makes signs in to the cluster for you and counts in the limit of 10 X.509 certificates a minute that the command line shares, so the page keeps the namespaces for a minute and the pods for 20 seconds, never refreshes by itself and shows a countdown when the server says to wait. A Kubernetes terminal has no Reconnect: after it ends, "Choose again" lists the pods again.

## Service approval

An agent announces its Kubernetes, database and TCP services (`POST /v1/agent/services`) when its tunnel connects and after each reload of its configuration. A new service waits for an administrator with `nodes.approve`. The approval covers the whole revision: the kind, the name and the labels, and the address and the settings of its kind, every one of them:

| Kind | Approved with the revision |
|---|---|
| `kubernetes` | `api`, `audit` (no address) |
| `postgres` | the address, `tls.ca_file` (the path; the content of the file is not approved), `tls.server_name`, `audit.queries`, `audit.max_query_bytes` |
| `tcp` | the address, `idle_timeout_secs` |

An approved revision never changes. When the agent announces a service with other labels, another address or other settings, a new revision waits for an administrator and the approved one stays the approved one; `service.requested` says what differs from the approved revision in `change` (`new` when there is no approved revision, `labels`, `settings` or `labels_settings`; `settings` covers the address). When the agent announces the approved configuration again, the waiting revision is dropped (`service.superseded`). Settings are compared by value with their defaults filled in, so the order of keys does not matter and a field that a newer version adds with its default does not make every service wait.

A different address or different settings, not different labels alone, put the approved revision out of sync: `service.out_of_sync` is written once when it happens and `service.in_sync` once when the agent announces the approved address and settings again. Approving the waiting revision ends it as well; `service.approved` with `replaced_id` records that, and no `service.in_sync` is written, so a `service.out_of_sync` is not always followed by a `service.in_sync` and alert rules must not expect them in pairs. Rejecting the waiting revision leaves the approved revision out of sync. Revisions approved before migration 0024 start in sync: until then each announcement overwrote the stored settings, so they are the ones the agent announces.

A rejection is remembered (migration 0025). Control keeps, per node, the kind, the name and a fingerprint of what was rejected: the SHA-256 of the labels, the address and the settings with their defaults filled in, so the same configuration written with other key order or without a defaulted field has the same fingerprint. While the agent of that node announces exactly that again, nobody is asked: no revision is created, no `service.requested` is written and a join token does not approve it either. Any change of the labels, the address or a setting is a new announcement and waits as usual. When a newer version of control computes the fingerprint differently, a rejected announcement is asked once more; it is never approved by mistake. A rejection is `current` while the agent announces that configuration; when the agent announces something else for that service or stops announcing it, the rejection stays but is no longer current. A rejected change of an approved service leaves the approved revision approved. When the change was to the address or the settings, the approved revision stays out of sync (`in_sync: false`; agents that read only `GET /v1/agent/services` do not serve it, see above) and the console shows it as `change_rejected`. When only the labels changed, the approved revision stays in sync (`in_sync: true`), its state is not `change_rejected`, and the remembered rejection is listed as its own `rejected` row.

Each node keeps at most 64 rejections. Every rejection is an administrator's decision, so only rejecting more than 64 different announcements of one node reaches the cap; then the oldest other rejection (by the second it was made, then by id) is deleted and `service.rejection_evicted` is written, and that announcement is asked again the next time it comes. The rejection just made is never the one deleted. A waiting revision of a node that is no longer active cannot be rejected (409 `node_not_active`, as for an approval) and nothing is remembered for it. Removing, replacing or revoking a node deletes its rejections; a node enrolled again gets a new identity, and its services are asked again. Removing an approved service (`DELETE /v1/admin/services/{id}`) is not a rejection: when the agent still announces it, it comes back as a new waiting revision at the next announcement.

To ask again about a rejected announcement, forget the rejection: `DELETE /v1/admin/service-rejections/{id}` (see [Resources in the console](#resources-in-the-console)). When the rejection was current, the waiting revision is created at once from the stored labels, address and settings, because the agent announces only when it connects; otherwise nothing is asked until the agent announces it again. `service.rejection_forgotten` names the revision it asked for, and that revision writes its `service.requested` as usual.

The agent reads what it may serve over its node certificate:

| Route | Answer |
|---|---|
| `GET /v1/agent/services` | `{"services": [{"id", "kind", "name"}]}`: the approved services of the calling node that its agent announces and that are in sync. An agent that reads only this route serves what its configuration declares, so control leaves out a service whose announced address or settings differ from the approved ones: such an agent stops serving it until the change is approved or its configuration is back to the approved one. The filter takes effect once control has accepted the new announcement: an agent that reads the route before that still gets the approved row, for as long as the announcement takes to be accepted (longer while it is retried after a 429 or a 5xx, and indefinitely when control refuses it with 422). Holding back unapproved settings is the agent's job (it reads `GET /v2/agent/services`); this filter only covers agents that do not |
| `GET /v2/agent/services` | `{"services": [{"id", "kind", "name", "address", "settings"}]}`: the approved services of the calling node that its agent announces, in sync or not, with the address and the settings of the approved revision (`address` is `null` for Kubernetes). An agent that reads it falls back to `GET /v1/agent/services` when control answers 404 |

Both answer at most 64 services, 403 `node_removed` for a node that is removed or unknown, and share one allowance of 12 reads per node with a refill of 12 a minute (429 with `Retry-After`).

The agent reads `GET /v2/agent/services` when its tunnel connects, right after control accepts its announcement, and every 54 to 66 seconds. It serves a service with its configuration when the configuration equals the approved address and settings; otherwise it keeps the approved settings it was already serving, or does not serve the service and logs `event=agent.service.unapproved_settings` with the fields that differ in `differs` (see [configuration.md](configuration.md#agentyaml)). An agent that has just restarted serves nothing it was not approved for, so a service whose change waits is down on that node until the change is approved or its configuration is set back. A read that fails (a timeout, a 5xx, a malformed answer) keeps the set the agent serves; 403 `node_removed` stops every service; a 404 or 405 makes the agent read `GET /v1/agent/services` instead, with enforcement of approved settings off (logged once as a warning), until `GET /v2/agent/services` answers again: the agent asks for it at each connection and at every tenth periodic read. These extra reads stay within the allowance of 12 reads a minute: in that mode a connection costs at most three reads (the v2 try, the v1 read and the read after the announcement), and the periodic reads add one v2 try every ten minutes or so.

An agent older than the server can meet approved settings that carry a field it does not know (a newer agent announced them and an administrator approved them). It cannot read them, so it does not serve the service and logs `event=agent.service.unapproved_settings` with `differs=settings`, while the console can show the service as approved with nothing to approve. The way out is to upgrade the agent, or to remove the service (`DELETE /v1/admin/services/{id}`) and let the agent announce it again for a new approval.

### Adding or changing a service on a node

Edit `/etc/jaunt/agent.yaml` and run `sudo systemctl reload jaunt-agent`. No SSH session on the node drops: the agent reads the file again and announces the new set on its open connection, and a new service shows up as waiting for approval a second or two later (see [Reloading the configuration](configuration.md#reloading-the-configuration)). `systemctl reload` only sends the signal and exits 0 even when the agent refuses the file; check what happened with `journalctl -u jaunt-agent -o cat | grep agent.config`: `agent.config.reloaded` when the new set is in use, `agent.config.reload_failed reason=...` when the old one stays. An agent older than this version stops on `SIGHUP` and systemd starts it again, which ends its sessions: on such a node run `sudo systemctl restart jaunt-agent` instead, and expect its open SSH sessions to drop.

A unit that `jaunt-agent install` wrote before this version has no `ExecReload`, and upgrading the agent binary or the package does not change it: the unit that `install` wrote in `/etc/systemd/system` takes precedence over the one in the package. On such a node `systemctl reload jaunt-agent` answers `Job type reload is not applicable for unit jaunt-agent.service`. After you upgrade the binary or the package, once, in this order:

```sh
grep -q '^ExecReload=' /etc/systemd/system/jaunt-agent.service || sudo sed -i '/^ExecStart=/a ExecReload=/bin/kill -HUP $MAINPID' /etc/systemd/system/jaunt-agent.service
sudo systemctl daemon-reload
sudo systemctl restart jaunt-agent
```

The restart is needed once: the agent that is still running is the old version, which has no handler for `SIGHUP`, so a `reload` before this restart would stop it and drop its SSH sessions anyway. From then on, use `sudo systemctl reload jaunt-agent`. On such a node `sudo kill -HUP "$(systemctl show --property MainPID --value jaunt-agent)"` also does what `reload` does, once the new version runs. A later `jaunt-agent install` writes the unit of its own version and runs `systemctl daemon-reload`, but it rewrites the managed `agent.yaml` as well, which drops `services` and every other key added by hand.

`ExecReload` runs `/bin/kill`, which Debian and Ubuntu ship in the `procps` package (the `jaunt-agent` package depends on it). Minimal images can lack it: install `procps` there, otherwise `systemctl reload jaunt-agent` fails with `203/EXEC` and the agent keeps running with the configuration it has.

## Resources in the console

The Resources page lists servers, Kubernetes clusters, databases and TCP applications in one table. It reads these routes:

| Route | Permission | What it answers |
|---|---|---|
| `GET /v1/web/resources` | a browser session | `{"resources": [...], "counts": {"all", "server", "kubernetes", "postgres", "tcp"}, "next", "truncated"}`. Filters, each at most once except `label`: `kind` (`server`, `kubernetes`, `postgres`, `tcp`), `state` (`connected`, `offline`, `pending`, `removed`, `rejected`, `change_rejected`), `q` (a name prefix), `label=key:value` (up to 16), `limit` (default 100, at most 500), `cursor` (from `next`). `counts` ignore `kind`, so they fill the kind filter. Someone with `nodes.approve` sees every server and live service, the pending services (not the pending servers: those are approved by their code), and with `state=removed` the removed ones; each row adds `id`, `revoked`, `host` (the node of a service), `hostname` (of a server), `address_hint`, `last_seen_at`, `flags` (`no_ssh`, `creates_accounts`, `change_waiting`, `name_taken`, `withdrawn`, `not_reached` when the caller's own roles do not reach it), `in_sync` (of a service row, `null` for other rows) and `rejection_id`. Every current rejection (see [Service approval](#service-approval)) is a row of its own with `state: "rejected"`, its kind, name and rejected labels, `host`, the rejected `address_hint`, `last_seen_at` (when the agent last announced it), `connect: null`, and `id` and `rejection_id` both the id of the rejection. An approved service with `in_sync: false`, no waiting revision and a current rejection has `state: "change_rejected"` and the `rejection_id` of that rejection; the rejection is listed as its own `rejected` row as well. Anyone else sees only what their roles reach, as `kind`, `name`, `labels`, `state` and `connect`, never a node behind a service, an address or an id, and never a revoked node or a service on one, a service its agent no longer announces, a pending service, a rejection or anything removed (`state=pending`, `state=removed`, `state=rejected` and `state=change_rejected` answer an empty list). `connect` says how the caller may connect: `{"logins": [...]}` for a server, `{"db_users": [...], "db_names": [...]}` for a database (`*` means any database), `{"kube_groups": [...]}` for a cluster, `{}` for a TCP application, `null` when their roles do not reach it. `truncated` is true when more than 10 000 nodes, 20 000 services or 20 000 current rejections exist and the list was cut |
| `GET /v1/web/add-config` | a browser session | `{"server", "ca_pin", "services_domain", "apt_repo"}`: the public URL, the internal CA pin (`sha256:` and the hash `jauntd ca init` printed), `services.domain` or `null`; `apt_repo` is `null` until a setting for it exists |
| `GET /v1/admin/resources` | `nodes.approve` | the administrator view of `GET /v1/web/resources`, always: the same filters, limits, pages and answer that someone with `nodes.approve` gets there, for a browser session, a signed request or an automation token. A browser session or a signed request gets `connect` and `not_reached` from the caller's own roles; an automation token gets `connect: null` in every row and no `not_reached` flag, because a token with `nodes.approve` does not receive its creator's access map; who may reach what is what `policy.read` answers. Whoever calls it without `nodes.approve` gets 403 and no list, never the view of a person; no parameter selects the view. For admin clients, which cannot use the console routes |
| `GET /v1/admin/add-config` | `nodes.approve` | the answer of `GET /v1/web/add-config`, for a browser session, a signed request or an automation token |
| `GET /v1/admin/pending` | `nodes.approve` | `{"enrolments", "services"}`: enrolments waiting for a code and pending service revisions on active nodes |
| `GET /v1/admin/services` | `nodes.approve` | each service in the list, and the service in the answers of `GET /v1/admin/services/{id}`, approve, reject and remove, carries `in_sync`: for an approved revision, `false` while its agent announces an address or settings that differ from it (see [Service approval](#service-approval)), which stays so after the waiting change is rejected, until the agent announces the approved configuration again or a new revision is approved. Agents that read only `GET /v1/agent/services` do not serve a service in that state |
| `GET /v1/admin/services/{id}` | `nodes.approve` | the service as in the service list, with `sessions` (`open`, `last_24h`) of this revision |
| `GET /v1/admin/services/{id}/revisions` | `nodes.approve` | the last 8 revisions of that service on its node, newest first, with `state` (`pending`, `approved`, `rejected`, `retired`: approved once and then replaced or removed), `labels`, `announced_labels`, `settings`, `address_hint`, `decided_by` and `decided_at` (who approved the revision and when; `null` for a revision that was never approved), `closed_by` and `closed_at` (who closed it and when: the approver of the revision that replaced it, the administrator who rejected it or the one who removed it; `null` while it is waiting or approved), and `outcome` (`replaced`, `rejected` or `removed`; `null` while it is waiting or approved) |
| `GET /v1/admin/service-rejections?node_id=` | `nodes.approve` | `{"rejections": [...], "next"}`: the remembered rejections of that node, oldest first, each with `id`, `kind`, `name`, `labels`, `address_hint`, `settings`, `rejected_by`, `rejected_at`, `last_announced_at` and `current`. `node_id` is required (otherwise 422 `invalid_node_id`); `limit` (default 50, at most 200) and `cursor` (from `next`) page it |
| `DELETE /v1/admin/service-rejections/{id}` | `nodes.approve` | forgets the rejection and answers `{"requested": <service id>}` when it was current and the waiting revision was created at once, `{"requested": null}` otherwise; 404 `not_found` for an unknown id, and again for one already forgotten; 409 `too_many_services` when the new revision would exceed the 64 waiting revisions of the node, and then the rejection is kept; 409 `node_not_active` when its node is no longer active, and then the rejection is deleted and nothing is asked (a repeat answers 404). A browser session needs the CSRF header, like every console write |
| `GET /v1/admin/services/{id}/access` | `sessions.read` | `allows` (role, users, groups, admin rights and what it gives: `db_users`/`db_names`, `kube_users`/`kube_groups`/`record_exec`/`record_input`, or nothing for TCP) and `denies` (`["*"]` for every value, `null` for a list the deny does not name) under the policy loaded now |
| `GET /v1/admin/nodes/{id}/access` | `sessions.read` | as before, plus `denies` with the `logins` each deny removes |
| `POST /v1/admin/access/preview` with `{"kind", "name", "labels"}` | `policy.read` | the same `allows` and `denies` for a resource that does not exist yet, for example to compare two revisions before approving |
| `GET /v1/admin/ca/db-client.pem` | `nodes.approve` | the public roots of the `db-client` CA as PEM (`application/x-pem-file`), for `ssl_ca_file` of a database; 404 when the server has no `db-client` CA |

`GET /v1/admin/sessions` also takes `kind` (`ssh`, `kube`, `db`, `tcp`) and `service_id`, and each session carries `kind`, `service_id`, `service`, and for a database `db_user` and `db_name`. The kinds are spelled differently on purpose: a resource is a `server`, `kubernetes`, `postgres` or `tcp` resource, a session is an `ssh`, `kube`, `db` or `tcp` session. The session list carries no per-session counts of queries or Kubernetes requests: the console shows when a session started and ended and its bytes; the counts are in the audit events `db.session.end` and `kube.session.end`.

Details the console has to follow:

- `connect.db_users` and `connect.db_names` are two independent lists: a user and a database taken one from each are not necessarily a permitted pair, because a deny can name a pair and two roles can grant different pairs. The pair is decided when the client connects.
- `q` matches a name prefix, not a substring: `q=web` finds `web-01` and `webhooks`, not `prod-web`.
- A server that the person's roles reach only through logins that cannot be used (a `{username}` that does not make a portable login; the terminal lists these as hidden logins) is not in the person's resource list, while `GET /v1/web/terminal/targets` still shows it with its hidden logins.
- `decided_by` and `decided_at` of a revision are `null` for one still waiting and for one that was never approved, a rejected revision included. `closed_by`, `closed_at` and `outcome` are `null` for revisions closed before migration 0024, which recorded no person for a rejection or a removal; rejections made before migration 0025 are not remembered, so such an announcement is asked once more.
- The remove dialog of a service takes the number of open sessions from `sessions.open` of `GET /v1/admin/services/{id}`; `DELETE /v1/admin/services/{id}` does not return it.
- `GET /v1/admin/pending` is limited to 30 calls a minute per caller, shared by every tab of that caller: poll it at most every 10 seconds.

### Changes and rejections in the console

The Resources list marks a service whose approved version has a newer one waiting as Change waiting, and one whose change you rejected as Change rejected; every remembered rejection that the agent still announces is a row of its own marked Rejected, which opens the rejection page (`#/resources/rejection/<id>?node=<node id>`). The State filter offers both states and neither is counted as pending: the bell and Pending approvals count only what waits for a decision. A service page explains the state: the approved version keeps working until the agent restarts, and after a restart the service is down until you decide, when the address or a setting differs; a rejected change leaves the approved version running and is not asked again until the agent announces something different. The revision history shows who approved each revision and how it ended (replaced, rejected or removed), and by whom. The rejection page and the Rejected requests panel of a server page, which also lists past rejections, have Forget: it deletes the rejection and, when the agent still announces that configuration, creates the waiting request at once (the answer's `requested` leads to its page); otherwise nothing is pending until the agent announces it again. The database and TCP guides say so when the configuration they wait for was rejected before, and link the rejection.

### Adding things from the console

Add new opens a page with four choices. Each one is a guide that ends with a step that waits until the new thing shows up (a check every 5 seconds while the tab is visible, for at most 15 minutes):

- Server: a form for a join token (an exact name or a prefix, labels, uses, lifetime, replace), then the commands for the server. The token is shown once, hidden until you ask for it, and never put into a command line: the guide writes it into a file that only root can read with `cat`, as [Enrol many nodes with join tokens](#enrol-many-nodes-with-join-tokens) requires. The server address and the CA pin in the commands come from `GET /v1/web/add-config`. The guide waits on `GET /v1/admin/join-tokens/{id}`.
- Kubernetes cluster: a join token for the node `kube-<name>` that also approves the cluster's Kubernetes service with the labels you give (`services` in the create request), the commands of the chart README (the token goes into a Secret from a file, not into `joinToken.value`) and the rights the chart creates. If the cluster shows up waiting, its labels differ from the token's.
- Database and TCP app: a form that writes one list item (`  - kind: ...`, indented by two spaces) to add under the `services:` key of `/etc/jaunt/agent.yaml` of the agent you choose, validated with the rules of [configuration.md](configuration.md#databases-and-tcp-services). For a database it also offers `GET /v1/admin/ca/db-client.pem` for `ssl_ca_file` and the `pg_hba.conf` line for the agent's address. The guide says to run `sudo systemctl reload jaunt-agent` on the node, which reads the file again without ending any SSH session, to check the result with `journalctl -u jaunt-agent -o cat | grep agent.config`, and points to the section "Adding or changing a service on a node" of the documentation for an agent installed before reload support. The guide says to add the item under the `services:` key that the file already has, to write the line `services:` first only when the file has none, and that a second `services:` key makes the agent refuse the file (`agent.config.reload_failed` with `reason: parse`). The guide waits on `GET /v1/admin/services?state=pending&node_id=` and links the review page; approval usually takes effect within a minute (the agent reads the approved list about once a minute).

Enter a server's code (`#/approve`) stays under Add new for a server that ran `jaunt-agent enroll` without a token. Pending approvals (`#/approvals`, the bell and the sidebar) count the servers waiting for a code and list the pending service revisions from `GET /v1/admin/services?state=pending`: servers are never listed, and the only bulk action is Reject. Join tokens (`#/join-tokens`) lists tokens by state (active, used up or expired, revoked), shows the nodes enrolled with each one and revokes with `DELETE /v1/admin/join-tokens/{id}`; revoking stops new enrolments and leaves the nodes and services that already enrolled alone. All of these pages need `nodes.approve`.

A server's `last_seen_at` is the last minute the sweep (every 60 seconds) saw its agent connected, so an offline node shows when it went away to within a minute; a connected one shows the current time. A service shows the time of its node, or of its last announcement when the agent no longer announces it. The time is kept in `nodes.last_seen_at` (migration 0022).

## Administering from the command line

`jaunt admin` sends the same requests as the console, signed by your session key (see `jaunt admin whoami`), so a person without a browser and a script that has your key can do the same work. Each command needs the administrator right of the route it calls (see the table above and `docs/configuration.md`); the right is checked by the server on every request.

| Task | Command |
|---|---|
| What waits for approval | `jaunt admin pending` |
| Everything in one table | `jaunt admin resources ls [--kind server\|kubernetes\|postgres\|tcp] [--state ...] [--label k=v] [-q TEXT] [--limit N]` |
| Nodes | `jaunt admin nodes ls [--state active\|removed] [--label k=v]`, `nodes show ID` (the node and its services), `nodes access ID`, `nodes rm ID` |
| Approve a server | `jaunt admin enrolments approve CODE`, `enrolments reject CODE`, `enrolments lookup CODE` |
| Services | `jaunt admin services ls [--state pending\|approved\|removed] [--kind ...] [--node ID]`, `services show\|revisions\|access ID`, `services approve ID [--label k=v]`, `services reject ID`, `services rm ID` |
| Join tokens | `jaunt admin join-tokens create (--name NAME \| --prefix PREFIX) [--label k=v] [--service kubernetes:NAME[@k=v,...]] [--uses N] [--ttl 2h] [--allow-replace]`, `join-tokens ls`, `join-tokens show ID`, `join-tokens rm ID` |
| What to give a new node or agent | `jaunt admin add-config [--format shell\|json\|helm]` |
| Revocations | `jaunt admin revocations ls`, `jaunt admin revoke (--user USER_ID \| --serial SERIAL \| --node NODE_ID) --reason TEXT`, `jaunt admin unrevoke ID` |
| Sessions | `jaunt admin sessions ls [--kind ssh\|kube\|db\|tcp] [--service ID] [--user EMAIL_OR_ID] [--node NAME_OR_ID] [--state routed\|active\|ended]`, `sessions show ID`, `sessions terminate ID [--reason TEXT]` |
| Audit trail | `jaunt admin audit query [--type TYPE] [--actor A] [--node ID] [--session ID] [--since TIME] [--until TIME] [--limit N]`, `audit export` (the same filters, JSON Lines) |
| Who would reach a resource | `jaunt admin access check --kind server\|kubernetes\|postgres\|tcp --name NAME [--label k=v]` |
| Certificate authorities | `jaunt admin ca status` |
| Remembered service rejections | `jaunt admin services rejections ls --node ID`, `services rejections forget ID` |
| Recordings | `jaunt admin recordings ls [--kind ssh\|kube\|db\|tcp] [--user EMAIL_OR_ID] [--node NAME_OR_ID] [--limit N]`, `recordings show SESSION`, `recordings download SESSION [-o FILE] [--force]`, `recordings play SESSION [--speed N] [--idle-limit SECS]` |

Things to know:

- `--json` prints the body of the server's answer byte for byte, with these exceptions. A list that needed more than one page (the command follows the `next` cursors up to `--limit`, and reads at most 64 pages) is printed as one re-serialised object with all the rows and the last `next`; when `--limit` cut a page in the middle, `next` is `null`, because the server's cursor would skip the rows that were cut. `nodes show --json` prints an object made by the command, `{"node": <the node>, "services": [<its services, up to 200 rows>], "services_truncated": <bool>}`. `enrolments lookup --json` prints the answer re-serialised (keys sorted) and without the approval intent. `enrolments approve|reject --json` print only the final answer of the server on standard output; the enrolment and the question go to standard error.
- Approving or rejecting a server takes the code the agent printed, not an id: the command looks the enrolment up, prints the node name, hostname, address, agent version and the key fingerprints, and asks on a terminal before it decides. Compare the fingerprints with the machine in front of you. `--yes` prints the same and decides without asking; use it only in a script that verified the machine in another way. The enrolment and the question are written to standard error, so a redirected standard output cannot hide the fingerprints from the person who answers. A lookup issues a new approval intent and cancels the previous one of that enrolment, writes an audit event and counts against the lookup limit, so do not run two lookups of one code at the same time; when the intent was replaced the command says so and you run it again.
- `join-tokens create` prints the secret on standard output, and nothing else goes there; the summary and a reminder go to standard error. The server keeps only a hash, so the secret cannot be shown again. With `--json` the whole answer, secret included, goes to standard output. Redirect it to a file with mode 0600 (`umask 077`) or into your secret store. The `--service` option names a Kubernetes service that the token approves when a node enrolled with it announces it, exactly as `jauntd join-token create --service` does (at most 8, labels as for nodes without the key `name`).
- `nodes rm`, `services rm`, `services reject`, `enrolments approve`, `enrolments reject` and `join-tokens rm` ask before they change anything (some read the node, the service or the enrolment first, to show you what you are about to change). Without a terminal they stop with exit status 2 unless you pass `--yes`.
- `services ls --kind` filters the rows after the server's answer and after `--limit`, because the server has no such filter; it cannot be combined with `--json`. Use `resources ls --kind` to filter on the server.
- Exit status of these commands (`jaunt admin whoami` and `jaunt admin tokens` still return 1 for a missing sign-in): 0 done; 1 the server refused (the message names the HTTP status and the error code) or the command failed; 2 a usage error, found before any request; 3 you are not signed in or the session key is not available (run `jaunt login`).
- Rights, checked by the server and not by the command: `revocations ls` and `sessions ls|show` need `sessions.read`; `access check` needs `policy.read`; `revoke` and `unrevoke` need `revocations.write`; `sessions terminate` needs `sessions.terminate`; `audit query|export` and `ca status` need `audit.read`; `services rejections ls|forget` need `nodes.approve`; `recordings show|download|play` need `recordings.read` and `recordings ls` needs `sessions.read`. See [Admin permissions](configuration.md#admin-permissions).
- `revoke` takes a user id, not an e-mail address, because that is what the route accepts: the id is in `sessions ls --json` (`user_id`) and in the audit events. `--serial` and `--node` take a certificate serial and a node id. The reason is required (1 to 256 characters without control characters); it is stored as written and anyone with `sessions.read` can read it, so put no secrets in it. `revoke`, `unrevoke`, `sessions terminate` and `services rejections forget` ask on a terminal and stop with exit status 2 without one unless `--yes` is given; `revoke` prints the revocation id and says when the subject was already revoked. The command does not read the confirmation from a pipe.
- `sessions ls --state` takes the states of the route: `routed` (authorized, the node has not started it), `active` (open) and `ended`. `--user` takes an e-mail address or a user id and `--node` a node name or id. `sessions terminate` reads the session first, shows who and where in the question, and answers as `docs/configuration.md` describes the route: ended and delivered (exit 0); ended but the order did not reach the node (exit 1, run it again to send the order again); `already_ended`, `child_session`, `not_found` and `unavailable` are printed with a short explanation and exit 1. The reason is at most 200 printable characters. With `--yes` the command sends the order without reading the session first, so a role that holds `sessions.terminate` without `sessions.read` can use it; without `--yes` the question names the user and the node only if the role may also read sessions, and otherwise says that the details could not be shown.
- What terminating a session ends: the connection and the shell of the session, within 5 seconds (the console says so in the Terminate dialog, and the audit trail keeps the reason `terminated`). A program that the person started without a terminal, for example `ssh host 'sleep 3000'`, is not stopped by it and can keep running on the node until an administrator stops it there; the dialog says so too. Terminating a session is not a revocation: the person can connect again.
- `audit query` follows the server's `next_cursor` up to `--limit` events (default 200, at most 10000) and prints time, type, actor, session and a short detail; the detail is cut at 60 characters, `--json` has all of it. `--since` and `--until` take RFC 3339; a time with an offset is converted to UTC, because the route accepts UTC only; `--since` must be earlier than `--until`, and both must lie between 1970-01-01T00:00:00Z and 9999-12-31T23:59:59.999Z. `audit export` prints the events as JSON Lines in the order the server returns them and prints at most 10000 events: when it reaches that cap without `--limit` it prints them, then stops with exit status 1 and says so, so that a cut trail is not taken for a whole one. Narrow it with `--since` and `--until`. With `--limit` the export stops at the limit, exits 0 and says on standard error when more events exist.
- `access check` sends `{"kind", "name", "labels"}` to `POST /v1/admin/access/preview` and prints, for every role that reaches such a resource, its members, groups, admin rights and what it allows, then the denies. It lists the e-mail addresses of role members. The policy `AccessTest` cases have no route, so there is no `policy test` command: run `jaunt policy check` on the policy files.
- `ca status` prints the answer of `GET /v1/admin/ca`: for each authority its keys, the trust set, the nodes that have and have not read it, the certificates still valid under older keys and what blocks or allows the next rotation step. Rotating a key stays a `jauntd` command on the server.
- `services rejections ls` needs `--node`, because the route answers for one node at a time. `services rejections forget` says whether a pending revision was created at once (and names the service, so that `jaunt admin services show ID` shows it) or not.
- `--json` of `audit query` and of the other lists above follows the rule at the top of these notes: the body of the server unchanged, except for a list that needed more than one page. Texts that come from the server are printed with control and invisible characters replaced by `?` in the tables; `--json` writes them as the server sent them. `audit export` re-encodes each event as one JSON line with its keys sorted (JSON escapes control characters), like `enrolments lookup --json`.
- `recordings ls` reads the session list (the route has no recording filter) and keeps the sessions whose recording is receiving, complete or incomplete; `--limit` counts those rows, pages of 200 sessions are read, at most 64. `--json` prints the answer of the server unchanged when no row was left out, and otherwise one re-serialised object with the kept rows. As in every list of these commands, a list cut inside a page by `--limit` prints `next: null`, because the cursor of the server would skip the rows that were cut. `recordings show` prints the manifest: size, times, whether there is terminal output, whether input was recorded, and whether the recording is incomplete and why; `--json` prints it unchanged. `download` and `play` read the manifest first and refuse a session with only a metadata recording. The answer must have exactly the size the manifest announces (`raw_bytes`): a longer answer is cut off with an error while it arrives, and a shorter or empty one is an error too, so nothing is saved or played from it. `download -o FILE` writes to disk and takes up to 16 GiB, and refuses (exit status 1) before it creates anything when the file system has less free space than the recording and 1 MiB; `download` to standard output holds the recording in memory and takes at most 512 MiB; `play` takes at most the playback limit of the server (`max_playback_bytes`, never more than 512 MiB). The server writes `recording.viewed` for these reads (at most one a minute per caller, session and kind): `download` asks for the download form of the route (`kind: download`), `play` for the stream (`kind: stream`), and the manifest is `kind: manifest`.
- `recordings download` writes the bytes exactly as the server sent them. With `-o FILE` it creates a temporary file with mode 0600 in the directory of FILE (exclusively, never through a symbolic link) and renames it to FILE only when the whole recording has arrived, so a failed, cut or interrupted download (Ctrl-C) leaves no file. Without `--force` an existing FILE is never replaced; with `--force` only a regular file is, and it is replaced by a new file with mode 0600: hard links to the old file keep the old content. A symbolic link, a directory, a FIFO or any other kind of file at FILE, and a directory in which the command may not create files, are refused (exit status 2 before any request), and also when it appears while the recording is downloaded (exit status 1; the rename that puts the file in place never replaces such an entry and never follows a link). The file system must support an exclusive rename (`renameat2` with `RENAME_NOREPLACE` and `RENAME_EXCHANGE` on Linux, `renameatx_np` on macOS). Where it does not (NFS and some FUSE and SMB mounts on Linux) `-o` refuses to save with exit status 1; redirect standard output instead (`download SESSION > FILE`). A volume whose exchange is a plain replace (FAT on macOS) is taken as such: with `--force` the old file is replaced. Without `-o` the recording goes to standard output only when standard output is not a terminal (exit status 2 otherwise), and only after it has arrived in full.
- `recordings play` plays the recording on the terminal and refuses to run when standard output is not a terminal (exit status 2). The recording is untrusted, so every piece of output passes an allow-list: printable text, newline, carriage return, tab and backspace, and the CSI sequences that only draw: colours and attributes (`m`), cursor movement (`A` to `H`, `d`, `f`), insert and delete of characters and lines (`@`, `P`, `L`, `M`), erase of characters (`X`), erase in line and in display except the erase of the scrollback (`K`, `J` with 0, 1 or 2), each with plain numeric parameters. Invisible and bidirectional format characters are dropped (zero-width characters, the byte order mark, the soft hyphen, embeddings, overrides and isolates, tag characters, the line and paragraph separators), because they can make the text on the screen read differently from the bytes. This includes U+200D (zero width joiner) and U+200C (zero width non-joiner), so emoji sequences such as families and flags are shown as their separate parts and some joining in Persian and Indic scripts is lost; `download` keeps every byte. Everything else is dropped whole: OSC (titles, hyperlinks, the clipboard), DCS, APC, PM and SOS strings, every other CSI (queries such as `6n` and `c`, mode switches such as the alternate screen, mouse reporting, bracketed paste and application keys, window manipulation, scroll regions), every other escape sequence (`ESC c`, charset switches), every other C0 and C1 control (including BEL, SI, SO and 8-bit CSI) and DEL. A sequence split between two pieces of output is put together before it is judged. A string (OSC, DCS, APC, PM, SOS) is discarded up to its end, whatever its length: up to BEL, ST, CAN, SUB or the next escape sequence, which starts afresh. A string that never ends therefore hides everything after it; when that happens, or when one string swallowed more than 4096 bytes, `play` says so on standard error after the playback (how many sequences were dropped and how many bytes were hidden, without any of them) and points to `download`. Ordinary dropped sequences are not reported. Any other sequence longer than 64 bytes is dropped and what follows it is shown as text; a sequence still open at the end of the recording is dropped. The header and the events are checked as in the console: version 2, events `[time, type, text]` with a time from 0 to 10000000 s; a time that goes back is taken as the previous one, and a malformed line stops the playback with its line number. Resizes, input and events of other types are skipped whatever their text. Each pause is the gap divided by `--speed` and never longer than `--idle-limit`. Input events are not shown and resizes do not resize the terminal. Ctrl-C stops the playback (exit status 0); at the end, after Ctrl-C and after an error the command itself resets the colours and attributes and shows the cursor (also when the command panics).
- What the filter does not protect against: the sequences it keeps (cursor movement, erase, insert and delete, colours and attributes including concealed text and equal foreground and background colours, backspace and carriage return) can overwrite and hide what is on the screen, and can draw a line that looks like the output of `jaunt` itself; read the end of the playback with that in mind, and use `download` to look at the bytes. The terminal must use UTF-8: in another encoding, bytes of multi-byte characters that the filter passes can be read by the terminal as control characters. A `.jaunt-recording-*.part` file can remain in the directory of FILE after the command is killed with SIGKILL or the machine loses power; delete it by hand.
- The server limits these routes per caller (see [Limits](#limits)); a `429` is printed as such, with `retry after N s` when the server says how long to wait (a whole number of seconds from 1 to 86400; anything else is ignored and the message says `retry later`).

## Account creation at first login

By default a user can log in only as an account that already exists on the node. A node can create the account at the first login instead: the policy still decides who may use which login, and the node decides, with its own rules, whether it will create that account. The operator of the node turns this on; the control plane cannot.

Two programs take part. The agent (`jaunt-agent`, the unprivileged user `jaunt`) notices that the account is missing and asks. The helper (`jaunt-host-users`, root) is started by systemd for each request on the socket `/run/jaunt/host-users.sock` (owner `root`, group `jaunt`, mode 0660), checks the rules in `/etc/jaunt/agent.yaml` itself and runs `useradd`. The helper can create accounts. It cannot change or delete one, and it never creates a login that the rules refuse. [security.md](security.md#account-creation-and-the-root-helper) states what a compromised agent can still do. Supported nodes: Debian 12 and 13, Ubuntu 22.04 and 24.04 and Rocky Linux 9, all with systemd. Alpine is not supported: the installer needs systemd, and BusyBox `adduser` differs from `useradd`.

### Enable it

Put `jaunt-agent` and `jaunt-host-users` together in a directory that only root can change, and install with the flag. The helper must be named `jaunt-host-users` and sit in the directory of the `--binary` path:

```sh
sudo install -d -m 0755 -o root -g root /opt/jaunt/bin
sudo install -m 0755 -o root -g root jaunt-agent jaunt-host-users /opt/jaunt/bin/
sudo /opt/jaunt/bin/jaunt-agent install --dry-run --create-accounts --binary /opt/jaunt/bin/jaunt-agent
sudo /opt/jaunt/bin/jaunt-agent install --create-accounts --binary /opt/jaunt/bin/jaunt-agent
```

With the `.deb` package both binaries are in `/usr/bin` and the second command is `sudo jaunt-agent install --create-accounts --binary /usr/bin/jaunt-agent`. The default `--binary /usr/local/bin/jaunt-agent` is refused on Debian and Ubuntu: `/usr/local` and `/usr/local/bin` are `root:staff` with mode 2775 there, so members of `staff` could replace a binary that root runs. Use the package, use `/opt/jaunt/bin`, or tighten the two directories with `chmod g-w,o-w` when that is safe on your system. The installer refuses, and changes nothing, when the helper is missing, is a link, belongs to another user, is writable by group or others, carries a setuid or setgid bit, or sits below a directory that is not owned by root or is writable by group or others. The error names the path. These checks happen at install time only: after you change the permissions of the helper or of a directory above it, and after every upgrade of the binaries, run `jaunt-agent install --create-accounts` again.

The installer writes the `host_users` section with `enabled: true` and the defaults of [configuration.md](configuration.md#host_users), the units `/etc/systemd/system/jaunt-host-users.socket` and `jaunt-host-users@.service` (the helper runs under `ProtectSystem=strict`, a private `/tmp` and network namespace, `NoNewPrivileges`, a seccomp filter of `@system-service` and only the capabilities `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER` and `CAP_FSETID`), enables the socket and restarts a running agent once. With `--no-service` it writes the files and prints the two `systemctl` commands to run. On a node that is already enrolled run it the same way; the enrolment is not touched.

It also warns about things that would stop the feature from working. Read the warnings:

| Warning | Meaning |
|---|---|
| `sshd -T` shows that AllowUsers is set | the accounts that the agent creates are not in `AllowUsers`, so `sshd` refuses them after the account exists. Add each one, or switch to `AllowGroups` and put a group from `groups` in it |
| `sshd -T` shows that AllowGroups is set | add to it a group listed in `groups` of the section |
| `/etc/nsswitch.conf` takes users from a directory service | creation stays off unless `allow_with_directory: true` is set; see below |
| `useradd`, `userdel` or `getent` not found | the helper refuses to create accounts until they are installed |
| `home_base` does not exist | create it (owned by root, not writable by group or others), or the helper service cannot start |
| SELinux is Enforcing | see the note below |

The section belongs to the operator. `install --create-accounts` keeps every value you wrote in it (it only sets `enabled: true`), and an install without the flag keeps it as it is. The installer does rewrite the rest of the managed `agent.yaml`: another top-level key that you added by hand, for example `recording:`, is lost when you run `install` again, so keep such keys in mind or put them back afterwards. Edit the section in a text editor, keep the file owned by root with mode 0644, and restart the agent. The helper reads the file again for every request; the agent reads it only when it starts, so a change of the uid range, `names`, `groups` or `enabled` needs `sudo systemctl restart jaunt-agent` to take effect on the agent side (`systemctl reload` does not apply the section and logs `agent.config.restart_needed`). If the section is wrong the agent and the helper do not create accounts at all (see "A broken section" below).

### Turn it off

Set `enabled: false` in the section and restart the agent. `install` without the flag never turns creation off. `jaunt-agent uninstall` removes the two helper units and, together with the managed `agent.yaml`, the section; it keeps every created account, their home directories, `/var/lib/jaunt-host-users` and the `jaunt-host-users` binary, and prints how many accounts it kept.

### What a user sees

The agent looks the login up with `getent passwd`. An existing account (including one made by an earlier request or by hand) is used as before and the helper is not asked. Only a missing account starts the creation, and only if the section is on, valid and the helper listens. The first login then takes a little longer: the account is created, then the login goes on.

| Case | Command line (`ssh`) | Web terminal |
|---|---|---|
| account created | the shell opens | a banner "Creating your account ..." while it runs, then "Account created." with the home directory (dismissable) above the terminal; the console never writes into the terminal area |
| creation off or not available | `Permission denied (publickey).` | "There is no account <login> on <node>." with the reference |
| the node refuses the login (name rule, reserved name, existing group of that name, existing home directory, `max_users`, no free uid) | `Permission denied (publickey).` | "Your account could not be created." with the reference |
| the helper failed, or the rate limit of 5 creations a minute was reached | `Permission denied (publickey).` | "The node could not create your account. Try again later." with the reference |
| the account exists but `sshd` refuses it (`AllowUsers`, `AllowGroups`, `DenyUsers`, PAM) | `Permission denied (publickey).` | the generic denial of the console |

On the command line the user never learns why: the text is the same generic refusal as for every other denial. A refusal by the helper is remembered by the agent for 60 seconds: the same login again in that time is refused at once, with the same reference, and the helper is not asked again. The name rules (`names`, reserved names) are checked by the agent first, so such a refusal never reaches the helper, leaves no line in the helper journal and gets a new reference for every attempt.

The reference `H-` plus eight hexadecimal digits identifies one attempt and is the key to the records of one attempt. The agent makes it for each attempt and gives it to the helper and to the control plane. Every attempt that reaches the helper has the reference in all three places below. Two cases have fewer: a refusal by the node rules that the agent checks first (name rule, reserved name) never reaches the helper, so the helper journal has no line; and a login that finds no account while creation is off or unavailable (`agent.host_user.missing`) has no `host_user.*` event in the control audit:

| Where | How to find it |
|---|---|
| agent log | `journalctl -u jaunt-agent -o cat \| grep H-1A2B3C4D`: the lines `agent.host_user.created`, `agent.host_user.refused`, `agent.host_user.helper_failed` and `agent.host_user.missing`, with `session_id` and `login`. The line `agent.ssh.auth` with `outcome=denied` and `reason` `no_account`, `account_refused` or `account_failed` has the same `session_id` |
| helper journal | `journalctl -t jaunt-host-users -o cat \| grep H-1A2B3C4D`: one line per request with `ref`, `session`, `login`, `outcome` (`created`, `exists`, `refused`, `failed`, `disabled`), `reason` or `stage`, `uid`, the exit status of `useradd` and up to 256 bytes of its error output. Only the helper journal has the details of a failure |
| control audit | `host_user.created`, `host_user.refused` and `host_user.helper_failed` carry `ref`. Query `GET /v1/admin/audit?type=host_user.` ([Audit](#audit)) and look at the field. Refusals are limited to a burst of 5 and then 1 every 10 seconds per node, and then counted in `suppressed`; `terminal.denied` for the web terminal has the reasons `no_account`, `account_refused` and `account_failed` |

When several first logins for the same new name arrive together, the agent makes the account once and logs one `agent.host_user.created`. The control audit can hold several `host_user.created` events for that one account with the same `ref`: one for each session that waited for the shared attempt (one to three in the test with eight parallel logins).

### Accounts the helper made

```sh
sudo jaunt-host-users list
sudo jaunt-host-users list --json
```

Columns: `LOGIN`, `STATE`, `UID`, `ACCOUNT`, `CREATED (UTC)`, `REF`, `SESSION`, `HOME`. `STATE` is `active` for a normal account, `pending` for a creation in progress and `unconfirmed` for one that ended in a state the helper could not verify; unconfirmed accounts count against `max_users` and the helper logs them at ERROR level. `ACCOUNT` compares the record with the system: `present`, `missing` (deleted since), `other_uid` (the name now belongs to another uid: the helper no longer treats it as its own), `unbound` (the record has no uid yet and the name exists) or `unknown` (the lookup was not possible). An account that carries a record and the same uid is the helper's; `jaunt` is written in its comment field for people only.

Accounts are never deleted automatically: not at logout, not on a timer, not at `uninstall`. To remove one, with its home directory and mail:

```sh
sudo jaunt-host-users list
sudo userdel --remove <login>
```

Check first that nobody uses the account and that the home directory holds nothing you need. The next request makes the helper forget the record (it logs `forgotten=<login>`) and the account stops counting against `max_users`. A login that was removed can be created again.

### A broken section

The agent reads `agent.yaml` strictly. An unknown key in `host_users`, or a value of the wrong type (`uid_min: abc`, `max_users: -1`, `groups: ops` instead of a list, `home_mode: 750` without quotes), makes it stop when it loads the file: `jaunt-agent run` prints `... is not a valid agent configuration: unknown field ... at line N` (or the type error) and exits with status 1, so the service does not start and `systemctl status jaunt-agent` shows that text. A value of the right type that is out of range or inconsistent (a range smaller than `max_users`, `uid_min` below 1000, `home_mode` of another string, a group that does not exist, a shell that is not in `/etc/shells`) does not stop the agent: it logs the warning `agent.host_user.config_invalid` with the reason, does not announce account creation, and every missing account is refused as `no_account`; the helper answers `disabled` for the same section. Fix the file and restart the agent.

### What the agent announces, and the probe

When its tunnel connects, the agent tells the control plane whether the node creates accounts, and repeats it every minute. The announcement is `true` only if the section is enabled and valid, the helper socket exists and accepts a connection, and the node takes no users from a directory. The console shows the marker "Creates accounts" on such a node only while that agent connection lasts. To check the socket the agent connects to it once for each tunnel connection and closes it without a request. That is one start of the helper unit that ends with exit status 1: `systemctl status` of the instance would show `failed`, the journal holds one warning `outcome=failed stage=request` per tunnel connection, and `CollectMode=inactive-or-failed` removes the instance at once, so no failed units pile up. The socket is probed only then, not every minute: if it appears after the agent connected, the node stays "does not create" until the agent reconnects, so restart the agent after you install the helper (the installer does it for a running agent). After a restart of the agent the marker can appear up to a minute late.

### Time budget of the first login

The agent waits up to 2 seconds for `getent`, 2 seconds for each report to the control plane and 11 seconds for the helper. The helper reads the request for at most 5 seconds, waits at most 2 seconds for its state lock (answers `failed` with the stage `busy` otherwise), gives `useradd` 5 seconds and the rollback with `userdel` 2 seconds more, and ends after at most 30 seconds (`RuntimeMaxSec`). The 45 seconds are the agent's own limit for authenticating a login (`AGENT_AUTH_DEADLINE`); when it runs out, the login ends as the generic refusal. The console's web terminal has a separate, outer bound of 50 seconds (`SETUP_TIMEOUT`) for the whole setup, so the agent's limit is the one that normally ends a slow first login. A first login that takes longer than that ends as the generic refusal; the account may still appear, and the next login finds it.

### Details that matter on a real node

- **UsePAM.** The account gets the password field `*`: password login is impossible, but `sshd` does not treat the account as locked. A locked hash (`!`) would be refused with `UsePAM no`; with `UsePAM yes` the PAM `account` modules decide. Both settings were tested on Debian 13 and Rocky Linux 9. Rocky's `sshd` prints a warning that `UsePAM no` is not supported there.
- **sshd rules still apply.** `AllowUsers`, `AllowGroups`, `DenyUsers`, `DenyGroups`, `/etc/security/access.conf` and PAM can refuse an account that was just created. The user sees the generic refusal, the account stays (within `max_users`), and `sshd` says why in its log (`not allowed because not listed in AllowUsers`).
- **Network directories.** With `passwd: ... sss`, `ldap`, `nis` or `winbind` in `/etc/nsswitch.conf` (for `sss` only while `/etc/sssd/sssd.conf` exists), creation is off and the helper answers `disabled`. With `allow_with_directory: true` the account is created. What the test showed about `sss_cache`: on Debian 13 (systemd 257, `sssd-common` and `sssd-tools` installed, `sssd` itself failed to start in the test container) the helper journal held `sss_cache` errors, `Unable to open config database [/var/lib/sss/db/config.ldb]`, while `useradd` exited 0 and the account was created; the same `sss_cache` command run by root outside the unit exited 0. The message says the SSSD database could not be opened from inside the unit; it does not tell whether `ProtectSystem=strict` or the missing database caused it, and a node with a running SSSD was not tested. On Rocky Linux 9 the same test showed no error. Making `/var/lib/sss` writable for the helper unit with a drop-in was not tested.
- **SELinux.** In containers SELinux is off and the label of the home directory could not be checked. On a node where it is Enforcing, create the first account and run `ls -Zd /home/<login>`: `useradd` sets the label, and the helper does not touch contexts. The installer prints this reminder.
- **Home directories on NFS or autofs.** `useradd --create-home` fails there; set another `home_base`.
- **Account and group numbers.** `useradd` chooses the uid itself within `uid_min` to `uid_max`, and the private group gets a number from the same range. A range without a free id ends as `refused` with the reason `uid_range`.
- **Failures in the middle.** If `useradd` fails after it made the account, the helper rolls back only what it made itself (account, group, home) and logs it (`rollback=removed`). Anything else becomes `unconfirmed`.

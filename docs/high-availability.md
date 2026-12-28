# Redundancy and scale-out (draft)

2026-12-28 · a proposal. The behavior under "What works today" and "What breaks" was tested on this date
with two gateways and one Postgres; everything under "Build order" is not built.

## In short

- **Several gateways on one database already work.** They share sessions, budgets, approvals, the kill
  switch and policy. If one dies, the others go on.
- **Postgres is the single point of failure**, and it stays the only place that holds state. Redundancy
  therefore means: two or more gateways, a load balancer, and Postgres with standbys that confirm every commit.
- **A gateway does not recover well when the database fails over.** It stays safe, but it can go on refusing
  tool calls until someone restarts it. This has to be fixed first (step 1).
- **Scaling out is mainly about CPU for the injection model.** One gateway with 4 cores reads about 8 short
  messages a second ([measured](cpu-classifier.md#how-fast-it-is)); each further gateway brings its own copy
  of the model and adds that much again.

## Goals

1. Losing one gateway, or one machine, does not stop the agents.
2. An update does not interrupt them.
3. No failure ever lets a call through unchecked or unrecorded. When in doubt the firewall refuses, as today.
4. No committed audit record, taint label or budget charge is lost in a failover.
5. More load is met by adding gateways, without changing agents or policy.

Not a goal: one installation spread over several regions that all accept writes. See "What we would not build".

## What works today

| What | How it is shared | Tested |
|---|---|---|
| Session taint, data classes, scores | Postgres, merged on every write | A secret sent through gateway A made gateway B refuse the web call in the same session |
| Budgets | reserved in one database update | 40 calls at once over two gateways against a budget of 10: exactly 10 allowed |
| Session ID, when the client sends none | computed from the conversation | the same on both gateways |
| Kill switch | Postgres notification, with a cache of 5 s as the safety net | refused on both gateways at once |
| Policy | Postgres notification, with a poll every 30 s as the safety net | from the code |
| Approvals, their notices and expiry | rows claimed one by one | from the code |
| Tenant exports (`fw export`) | leases; a stopped gateway's records are sent by the others | 1,200 records from two gateways, none sent twice |
| Audit log | one chain per gateway | gateway killed under load: its chain still verifies |
| A gateway dies | nothing is kept only in its memory that a decision needs | killed with `kill -9` under load: 268 of 268 requests to the other one succeeded |

Requests in progress on the gateway that dies are lost, and the client has to send them again. So are its
queued records of ordinary events; records of calls with side effects are committed before the call goes out.

A client does not have to stay with one gateway, so the load balancer can spread requests freely. The one
exception is problem 10.

The egress proxy (`fw-proxy`) keeps its state in the same database, but was not part of this test. A tunnel
that is open ends with the process that holds it.

## What breaks

Ordered by how much it matters.

| # | Problem | What happens |
|---|---|---|
| 1 | **No time limit on database queries.** If the database machine disappears without closing its connections, a query in progress waits for an answer that never comes. | Tested by cutting the connection for 5 s and then offering a working database again. Requests waited up to 30 s, also well after the database was back. If the audit writer was in the middle of a commit, **that gateway refused every call with side effects from then on** (`audit_unavailable`). It had not recovered when the test ended after 78 s, and nothing in the code would end the wait. |
| 2 | **`/readyz` only asks whether the database answers `SELECT 1`.** | In the case above it said "ready" while the gateway refused calls, so a load balancer would keep sending traffic to it. While the database is dark, the check itself hangs. |
| 3 | **Two gateways with the same `FW_NODE_ID` are not noticed.** The Compose file gives its gateway the name `gateway-1`, so a copy of it on a second machine has the same one unless someone changes it. | Tested: 976 of 1,200 records were exported twice, and only 100 of 200 requests appeared in the metrics. The audit chain itself stayed intact. |
| 4 | **A stopping gateway closes its door at once.** It finishes the requests in progress, but does not first tell the load balancer, and waits for them without a limit. | Some new connections are refused during every update. Docker kills a container 10 s after asking it to stop, by default; queued records are then lost. |
| 5 | **Notifications can be missed when the connection breaks quietly.** The policy and kill switch listeners reconnect without reading what they missed. | Bounded by the safety nets: 3.8 s for a block in the test (5 s at most by default), up to 30 s for a policy. `FW_AUTH_CACHE_TTL_SECS` lengthens the first. |
| 6 | **Every audit commit sends a notification for the live view.** Postgres lets only one such commit finish at a time, in the whole database server. | Adding gateways does not add audit commits. See "Where the limits are". |
| 7 | **A commit whose answer was lost is tried again.** | The same decision can be in the chain twice. Harmless for security, wrong for counting. From the code, not tested. |
| 8 | **Limits count per gateway**: wrong API keys per address, requests at once, failing providers. | With N gateways the first two are N times as high. |
| 9 | **The export set by environment variables** sends only its own gateway's records. | The last records of a gateway that never returns are not sent. Use `fw export` instead. |
| 10 | **Each gateway has its own connection to a tool server.** | A tool server that remembers something between calls, such as an open browser page, may get the first call from one gateway and the next from another. Most tool servers do not. From the code, not tested. |

## Layouts

**A. One machine (today).** One gateway, one Postgres. Services restart by themselves. Right for a pilot and
for the 8 GB machine.

**B. Two gateways on one machine.** Survives a crash of a gateway and allows updates without interruption. It
does not survive the loss of the machine, and the two share its CPU, so it is not faster.

**C. Redundant.** The target.

```
                 agents
                   │ TLS
          ┌────────▼─────────┐
          │  load balancer   │   checks /readyz; no route around the firewall
          └──┬──────┬─────┬──┘
             │      │     │        any gateway can take any request
        ┌────▼─┐ ┌──▼───┐ ┌▼─────┐
        │ gw-1 │ │ gw-2 │ │ gw-3 │   own name, own audit chain, own copy of the model
        └──┬───┘ └──┬───┘ └─┬────┘
           └────────┼───────┘
                    │ one address that follows the primary
          ┌─────────▼────────┐  confirms every commit  ┌───────────┐
          │ Postgres primary ├────────────────────────▶│ standby 1 │
          │                  ├────────────────────────▶│ standby 2 │
          └──────────────────┘   (one of the two)      └───────────┘
```

- Two gateways are enough for redundancy if one alone can carry the load. With three, one can be updated
  while another fails.
- Spread gateways, and the database servers, over machines or zones. Two on one machine are one failure.

**D. Cells.** Several complete copies of layout C, each for a group of tenants. For very large installations,
for a second region, or to keep one tenant's data in one country.

### What the database must do

**Commits must wait for a standby.** With ordinary asynchronous replication, a failover can lose the last
moments. For this product that means a taint label or a budget charge that no longer exists, and audit records
that were already exported but are gone from the chain. The gateway then gives the same numbers to new records,
and a destination that overwrites by number loses the old ones.

- **Managed:** a service with a synchronous standby. Amazon RDS, for example, documents
  [60 to 120 seconds](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.Failover.html)
  for a failover with one standby and
  [typically under 35 seconds](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/multi-az-db-clusters-concepts-failover.html)
  with two.
- **Run by yourself:** three servers and a tool that decides who leads, such as Patroni, or CloudNativePG on
  Kubernetes, which recommends synchronous replication
  [from three instances up](https://cloudnative-pg.io/docs/1.28/replication/). With two servers, commits stop
  whenever the standby is away.
- Set it to refuse a failover that could lose data. Then losing two of three servers stops the firewall, which
  is the answer goal 3 asks for.
- During the failover, all gateways refuse. The agents wait for as long as the database takes, plus the time
  that step 1 below is meant to shorten.
- If data was lost after all (a forced failover, or a restored backup): give every gateway a new name before it
  starts. Old and new records then cannot share a number.

### What the load balancer must do

- Check `/readyz` every few seconds with a short time limit.
- Try another gateway only if the connection could not be made. A request that was already sent may have
  reached the model.
- Allow long replies: streams can be quiet for minutes. The console's live view is a WebSocket.
- Name its address in `FW_TRUSTED_PROXIES`. Otherwise all agents look like one address, and share its limit
  for wrong keys.
- **Never fall back to the provider directly** when no gateway is ready.

### What the gateways must share, and what not

| The same on all | Different on each |
|---|---|
| `FW_MASTER_KEY`, `FW_AUDIT_SIGNING_KEY`, provider keys (`FW_UPSTREAM_KEY_*`) | `FW_NODE_ID` |
| limits, time limits, the model's files | |
| version, except during an update | |

- Keep a gateway's name when it is replaced, so that its chain goes on. On Kubernetes that is a StatefulSet;
  a Deployment makes a new name, and a new chain, for every pod.
- Clocks must be in step (NTP): records and metrics carry the gateway's time.

## Where the limits are

**1. CPU for the model comes first.** With the injection model, one gateway with 4 cores reads about 8 short
messages a second. Three gateways on three such machines read about 24. Without the model this limit is
far away. Plan so that the load still fits when one gateway is missing.

**2. Then database connections.** One gateway holds up to 16, and Postgres allows 100 by default: that is
about five gateways. Raise Postgres's limit first. A pooler such as PgBouncer
[cannot pass on `LISTEN`](https://www.pgbouncer.org/features.html) in the mode that saves connections, so the
three listeners of each gateway would need a second, direct address.

**3. Then audit commits.** Each gateway writes its records in groups, one group at a time, with one commit per
tenant in the group. The notification for the live view makes the groups of all gateways queue behind each
other, and the queue also waits for the standby:

| Commits a second, 32 writers at once | without the notification | with it (today) |
|---|---|---|
| no standby | 6,900 | 3,400 |
| standby on the same machine | 6,600 | 1,600 |
| standby that answers after 2 ms | 4,600 | **320** |

Measured with `pgbench` on Postgres 16, 4 seconds each, with a transaction like the audit writer's, on a fast
disk; read the ratios, not the absolute numbers. Because records travel in groups, 320 commits are not 320 tool
calls: for one tenant this is no limit in practice. It becomes one with many tenants active at once. With 50
tenants on 4 gateways, one round is up to 200 commits, or about 0.6 s that a tool call waits.
[Others have hit the same lock](https://recall.ai/blog/postgres-listen-notify-does-not-scale).

One request costs the database about 4 transactions for a chat message and 9 for a tool call (measured, reads
included).

## Build order

**Step 1: recover without help.** Worth it even for one gateway on one machine.

- Time limits on everything that waits for the database: a few seconds to get a connection, a limit on every
  query, and one on the audit commit, after which the connection is thrown away.
- Before a commit is tried again, check whether the first try arrived (problem 7).
- `/readyz` answers within a second. It says "not ready" when the audit writer has not been able to commit, and
  while the gateway is stopping.
- On stop: say "not ready" first, go on serving for a few seconds, then finish what is in progress, with a
  limit. Set Compose's `stop_grace_period` to match.
- A gateway registers its name in the database and refuses to start while another live one uses it. Export
  leases belong to the running process, not to the name.
- The listeners read again what they may have missed after every reconnect.
- The live view's notification leaves the audit commit: at most a few a second per gateway, sent separately.

*Done when* these run as automated tests: the database goes dark in the middle of an audit commit and every
gateway works again within 10 s after a new primary answers; two gateways with one name cannot both run;
stopping a gateway behind a load balancer loses no request; the live view no longer limits audit commits.

**Step 2: two gateways, ready to use.** Layout B as a Compose file with a load balancer, a guide, and a test
in CI that kills and updates gateways under load. Calls of one session to a tool server marked as "keeps state"
go to the same gateway, or such servers are named as unsupported. A rule for database changes: the previous release must be
able to run on the new schema, checked in CI, so that gateways can be updated one after the other.

**Step 3: the database.** Layout C with a managed service, and one with three servers of our own; a failover
drill like the [backup drill](backup-restore.md) with the measured time; monitoring for a missing standby.

**Step 4: Kubernetes, if someone needs it.** A chart with a StatefulSet, a job for database changes, a rule
that keeps at least one gateway running, and scaling on CPU.

**Step 5: more scale, only when measurements ask for it.** One commit for several tenants, a pooler with a
direct address for the listeners, a read copy for the console, cells.

## What we would not build

- **One owner per session, with requests forwarded to it.** [`design.md`](design.md) planned this. Shared state
  in Postgres has turned out to be enough and is far simpler: there is no ownership to move when a gateway
  dies. The price: of two requests of one session at the same moment, one may not see what the other has just
  recorded. That is already so with a single gateway.
- **Redis for session state.** A second system that must not lose data, and a second reason to refuse.
- **One installation writing in several regions.** Budgets and taint need one truth. Use a cell per region, and
  a remote copy of the database for disasters.

## Open decisions

1. **What must we survive?** A crashed gateway (layout B) or a lost machine (layout C)?
2. **Who runs Postgres?** Recommended: a managed service, unless the data must stay on our own machines.
3. **No standby answers: stop or go on?** Recommended: stop. The alternative is to go on and risk losing the
   last records if the primary fails too.
4. **Is Kubernetes needed** by a first user, or is Compose enough?

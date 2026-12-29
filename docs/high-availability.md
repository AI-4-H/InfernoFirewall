# Redundancy and scale-out

2026-12-28 · step 1 of the build order is built, the other steps are not. How to set it up:
[`several-machines.md`](several-machines.md).

## In short

- **Several gateways on one database work.** They share sessions, budgets, approvals, the kill switch and policy. If
  one dies, the others go on. The failure of a machine, updates and a database failover were tested with two gateways
  behind a load balancer ([results](several-machines.md#5-what-happens-when-something-fails)).
- **Postgres is the single point of failure**, and it stays the only place that holds state. Redundancy
  therefore means: two or more gateways, a load balancer, and Postgres with standbys that confirm every commit.
- **After a database failover the gateways recover by themselves**, within seconds.
- **Scaling out is mainly about CPU for the injection model.** One gateway with 4 cores reads about 8 short
  messages a second ([measured](cpu-classifier.md#how-fast-it-is)); each further gateway brings its own copy
  of the model and adds that much again.

## Decisions

| Question | Decided |
|---|---|
| What must it survive? | The loss of a machine: layout C below, with gateways on two or more machines |
| Who runs Postgres? | Somebody else, such as a managed service. Its failover is not our job; coping with it is |
| Bundled Postgres | Stays the default for one machine; an external one is optional |

## Goals

1. Losing one gateway, or one machine, does not stop the agents.
2. An update does not interrupt them.
3. No failure ever lets a call through unchecked or unrecorded. When in doubt the firewall refuses, as today.
4. No committed audit record, taint label or budget charge is lost in a failover.
5. More load is met by adding gateways, without changing agents or policy.

Not a goal: one installation spread over several regions that all accept writes. See "What we would not build".

## What is shared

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
| A name | one row per running process; a second one with the same name does not start | two gateways started with one name; one killed and started again |
| A gateway dies | nothing is kept only in its memory that a decision needs | killed with `kill -9` under load: 268 of 268 requests to the other one succeeded |

Requests in progress on the gateway that dies are lost, and the client has to send them again. So are its
queued records of ordinary events; records of calls with side effects are committed before the call goes out.

A client does not have to stay with one gateway, so the load balancer can spread requests freely. The one
exception is problem 10.

The egress proxy (`fw-proxy`) keeps its state in the same database and registers its name in the same way, but two
of them behind a load balancer were not tested. A tunnel that is open ends with the process that holds it.

## What broke, and what still does

Found by testing two gateways before step 1.

| # | Problem | Now |
|---|---|---|
| 1 | **No time limit on database queries.** When the database machine disappeared, requests waited up to 30 s, and an audit writer caught in a commit never recovered: that gateway refused every call with side effects until it was restarted. | Fixed. Every statement, commit and wait for a connection has a limit of 5 s, and dead connections are replaced |
| 2 | **`/readyz` said "ready"** while the gateway refused calls, and hung while the database was dark. | Fixed. It answers from what the gateway already knows |
| 3 | **Two gateways with the same `FW_NODE_ID` were not noticed.** 976 of 1,200 records were exported twice, and only 100 of 200 requests were counted. | Fixed. The second one does not start |
| 4 | **A stopping gateway closed its door at once**, and waited for requests without a limit. | Fixed. It first says "not ready" and goes on serving; then it has a limit |
| 5 | **Notifications could be missed when the connection broke quietly**: up to 5 s late for a block, 30 s for a policy. | Fixed. A listener notices within about 10 s, and reads again what it may have missed |
| 6 | **Every audit commit sent a notification for the live view.** Postgres lets only one such commit finish at a time, in the whole server. | Fixed. Notices go out separately, at most 4 a second per gateway |
| 7 | **A commit whose answer was lost was tried again**, so a decision could be in the chain twice. | Fixed. The writer first looks whether it arrived |
| 8 | **Limits count per gateway**: wrong API keys per address, requests at once, failing providers. | Open. With N gateways the first two are N times as high |
| 9 | **The export set by environment variables** sends only its own gateway's records. The last records of a gateway that never returns are not sent. | Open. Use `fw export` instead |
| 10 | **Each gateway has its own connection to a tool server.** One that remembers something between calls, such as an open browser page, may get the first call from one gateway and the next from another. Most do not. | Open (step 2). From the code, not tested |

## Layouts

**A. One machine.** One gateway, one Postgres. Services restart by themselves. Right for a pilot and
for the 8 GB machine.

**B. Two gateways on one machine.** Survives a crash of a gateway and allows updates without interruption. It
does not survive the loss of the machine, and the two share its CPU, so it is not faster.

**C. Redundant.** What we aim for, and what the [guide](several-machines.md) sets up.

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
- During the failover, all gateways refuse. The agents wait for as long as the database takes, plus a few seconds.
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
about five gateways, with room for commands. Raise Postgres's limit first. A pooler such as PgBouncer
[cannot pass on `LISTEN`](https://www.pgbouncer.org/features.html) in the mode that saves connections, so the
four connections that each gateway keeps for itself would need a second, direct address.

**3. Then audit commits.** Each gateway writes its records in groups, one group at a time, with one commit per
tenant in the group. A notification for the live view used to be part of that commit. It made the groups of all
gateways queue behind each other, and the queue also waited for the standby. That is why it was moved out:

| Commits a second, 32 writers at once | without the notification (now) | with it (before) |
|---|---|---|
| no standby | 6,900 | 3,400 |
| standby on the same machine | 6,600 | 1,600 |
| standby that answers after 2 ms | 4,600 | **320** |

Measured with `pgbench` on Postgres 16, 4 seconds each, with a transaction like the audit writer's, on a fast
disk; read the ratios, not the absolute numbers. Records travel in groups, so a commit can hold many tool calls. What
is left is one commit per tenant and group: with many tenants active at once, a gateway writes them one after the
other. [Others have hit the same lock](https://recall.ai/blog/postgres-listen-notify-does-not-scale).

One request costs the database about 4 transactions for a chat message and 9 for a tool call (measured, reads
included).

## Build order

**Step 1: recover without help. Built.** Problems 1 to 7 above. These run as automated tests:

- The database goes dark in the middle of an audit commit, and the writer goes on within seconds after a new primary
  answers, with every record in the chain once (`fw-audit/tests/outage.rs`).
- Two gateways work again within 10 s, and everyone gets an answer while the database is away
  (`fw-gateway/tests/failover.rs`).
- Of two gateways with one name, the second does not run; a killed one frees its name.
- Two gateways behind a load balancer are stopped and started one after the other: no request is lost.
- After a network outage, transactions that the old connections left behind do not block the new ones for long
  (`fw-store/tests/outage.rs`).

An external database is optional: `deploy/docker-compose.external-db.yml`. All tests also passed with an owner
that is not a superuser and over verified TLS (without TLS for those that cut the connection).

**Step 2: the rest for several gateways.** Calls of one session to a tool server marked as "keeps state"
go to the same gateway, or such servers are named as unsupported. A rule for database changes: the previous release must be
able to run on the new schema, checked in CI, so that gateways can be updated one after the other.

**Step 3: the database.** A failover drill with a real managed service, like the
[backup drill](backup-restore.md), with the measured time. Three servers of our own only if somebody needs them.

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

1. **No standby answers: stop or go on?** Recommended: stop. The alternative is to go on and risk losing the
   last records if the primary fails too. It is a setting of the database.
2. **Is Kubernetes needed** by a first user, or is Compose enough?

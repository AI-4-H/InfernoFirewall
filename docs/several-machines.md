# Several machines, one external database

How to run the firewall so that it survives the loss of a machine: a gateway on each of two or more machines, a
load balancer in front, and a Postgres that somebody else looks after. The same database setup also works for
one machine. Why it is built like this, and what is not done yet: [`high-availability.md`](high-availability.md).

## 1. The database

Any PostgreSQL 16 will do, such as a managed service. It has to offer:

- **One address that leads to the current primary**, also after a failover. A list of hosts in the address is
  not supported.
- **Commits that wait for a standby** (often called synchronous, or "high availability"). Without that, a failover
  can lose the last moments: taint labels, budget charges and audit records.
- **An owner that may create roles.** It does not have to be a superuser. For example:

```sql
CREATE ROLE fw_owner LOGIN CREATEROLE PASSWORD '...';
CREATE DATABASE firewall OWNER fw_owner;
```

- **A direct connection.** A pooler that hands a connection to somebody else after each transaction (PgBouncer in
  transaction mode, and proxies like it) loses the messages that carry the kill switch and new policy to the
  gateways, without an error.
- **Enough connections**: `FW_DB_MAX_CONNECTIONS` (16) for each gateway, 8 for each `fw-proxy`, and about 10 for
  commands and maintenance.

### Encryption

Add `sslmode=verify-full` to every address. Only then does the gateway make sure that it talks to your database and
nobody in between; without it, it logs a warning at start for a host that looks remote.

If the database's certificate comes from the provider's own authority (Amazon RDS, Google Cloud SQL and others),
download that authority's certificate and name it as well: `sslmode=verify-full&sslrootcert=/path/to/ca.pem`.

### Prepare it, once

```sh
export OWNER_URL='postgres://fw_owner:...@db.example.com:5432/firewall?sslmode=verify-full'
FW_APP_ROLE=fw_gateway FW_APP_PASSWORD='a long random password' target/release/fw --database-url "$OWNER_URL" migrate
```

This also creates the restricted role `fw_gateway` that the gateways use. With Compose, below, it happens by itself.

## 2. The gateways

| The same on all machines | Different on each |
|---|---|
| the database addresses | `FW_NODE_ID`, such as `gw-1` and `gw-2` |
| `FW_MASTER_KEY`, `FW_AUDIT_SIGNING_KEY`, provider keys | the TLS certificate, if it names the machine |
| all limits, the model's files, the version | |

**Keep a machine's name when you replace it**, so that its audit chain goes on. If a second gateway starts with a
name that is in use, it says so and stops. After a crash, the same name can be used again after about 8 seconds; the
gateway waits for that by itself.

### With Compose

On each machine, in `.env`:

```sh
FW_NODE_ID=gw-1                                # another one on each machine
FW_APP_PASSWORD=...                            # the password of fw_gateway
FW_OWNER_DATABASE_URL=postgres://fw_owner:...@db.example.com:5432/firewall?sslmode=verify-full
FW_DATABASE_URL=postgres://fw_gateway:...@db.example.com:5432/firewall?sslmode=verify-full
FW_MASTER_KEY=...
FW_AUDIT_SIGNING_KEY=...
FW_TRUSTED_PROXIES=10.0.0.5                    # the load balancer
```

In an address, write characters such as `@`, `/`, `#` or `%` in a password as `%40`, `%2F`, `%23`, `%25`; a password
of letters and digits avoids that. Put the provider's certificate authority, if there is one, in
`deploy/db-ca/ca.pem` (readable for everybody) and add `&sslrootcert=/run/db-ca/ca.pem` to both addresses. Then:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.external-db.yml --env-file .env up --build -d
```

The bundled Postgres is not started. The database changes and the maintenance loop run on every machine; they wait
for each other. `POSTGRES_PASSWORD` is not needed.

API keys must not cross the network readable, so give the gateways certificates and only then open the port
(`FW_PUBLISH_ADDRESS=0.0.0.0`): see [TLS](install.md#docker-compose).

### Without Compose

As in the [install guide](install.md#5-run-the-gateway), with these addresses. Give the process 50 seconds to stop
before it is killed (systemd: `TimeoutStopSec=50`), and let `fw partitions ensure`, `fw usage rollup` and
`fw usage prune` run every few hours on at least one machine. More than one is fine.

## 3. The load balancer

Any gateway can take any request. A configuration for HAProxy, with which the results below were measured:

```
frontend agents
    mode http
    bind :443 ssl crt /etc/haproxy/firewall.pem alpn http/1.1
    timeout client 15m
    timeout http-request 30s
    default_backend gateways

backend gateways
    mode http
    balance leastconn
    option forwardfor
    timeout connect 2s
    timeout server 15m
    timeout tunnel 1h
    # Another gateway only when the connection itself failed: a request that was
    # sent may have reached the model.
    retries 3
    option redispatch 1
    retry-on conn-failure
    # Notice a machine that is gone, also in the middle of a long reply.
    option srvtcpka
    srvtcpka-idle 10s
    srvtcpka-intvl 3s
    srvtcpka-cnt 3
    option httpchk GET /readyz
    timeout check 2s
    default-server check inter 2s fall 2 rise 2 tcp-ut 15s ssl verify required ca-file /etc/haproxy/gateways-ca.pem
    server gw-1 gw-1.internal:8080 verifyhost gw-1.internal
    server gw-2 gw-2.internal:8080 verifyhost gw-2.internal
```

For another product, the same rules:

- **Check `/readyz`**, not `/healthz`. It answers 503 when the gateway cannot write audit records, when the database
  is away, and when it is about to stop.
- **Check often enough**: the interval times the number of failures must be shorter than `FW_DRAIN_SECS` (5), the
  time for which a stopping gateway goes on serving.
- Allow quiet times of minutes: models think, and streams pause. The console's live view is a WebSocket.
- Do not end the requests in progress when a check fails. A stopping gateway finishes them.
- **Never send agents to the provider directly** when no gateway is ready.

The load balancer must not be the next single machine: use your cloud's, or two with an address that moves.

## 4. Updates

One machine after the other; the others carry the load meanwhile.

1. Read [`upgrade.md`](upgrade.md) for what the new version changes. Take a backup.
2. On the first machine, get the new version and run the Compose command above again. It applies the database
   changes, stops the gateway in an orderly way and starts the new one.
3. Wait until `/readyz` answers 200, then go on with the next.

An update that needs all gateways stopped says so in `upgrade.md`.

## 5. What happens when something fails

Measured on 2026-12-28 with two gateways, the HAProxy configuration above and 12 agents sending requests without a
pause, all on one computer, with the time limits left at their defaults:

| Event | What the agents saw |
|---|---|
| One gateway after the other is updated | nothing: no request failed |
| A gateway crashes | the requests it was working on are lost; the others go on |
| A machine disappears without a word | the 3 requests it was working on failed after 19 s; the other gateway answered all others without delay |
| That gateway starts again | it is ready after about 8 s |
| The database goes away | requests in progress are refused after 5 to 10 s; new ones at once, when the load balancer has noticed (about 8 s) |
| A new primary answers | requests succeed again about 5 s later, 4 of which the load balancer needs to notice |
| The network to the database fails for 9 s | the same, about 5 s after it is back; up to 10 s, if a row was locked at that moment |

After all of this, the audit chains were complete, with no record twice.

Refused means: no model is asked and no tool is called. Agents get `503`, which most client libraries try again by
themselves. During a database failover nothing passes the firewall, on purpose: it could neither check the kill
switch nor write the record.

Limits and counters that each gateway keeps for itself are not shared: `FW_MAX_WRONG_KEYS` and
`FW_MAX_CONCURRENT_REQUESTS` count per gateway, so two gateways allow twice as many.

A tool server that remembers something between calls, such as an open browser page, may get one call from one gateway
and the next from another. Most tool servers do not.

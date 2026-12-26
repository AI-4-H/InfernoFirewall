# Backup and restore of Postgres

The database is the product's state: policy bundles, the tool registry, sessions, approvals, and above all
the **audit log**, which is tamper-evident only if you can show the restored copy is the one that was
written. So a restore is not finished until `fw audit verify` passes against the **pinned public key**.

## Backup

Logical backups with `pg_dump` in custom format, taken as the owner, without owners (roles are cluster-wide
and are created before restore):

```sh
pg_dump --format=custom --no-owner --file=firewall-$(date +%F).dump "$OWNER_URL"
```

ACLs and row-level security policies are part of the dump and come back with it. Take the dump while the
gateway runs; `pg_dump` uses a consistent snapshot. Also keep, **outside the database**:

- the audit **public key** (the pin), and the signing seed in your secret manager;
- `FW_MASTER_KEY` (without it, stored MCP credentials in the dump cannot be opened);
- your gateway environment (node ids, provider key variables).

Continuous archiving (WAL, point-in-time recovery) is the right tool for a recovery point under minutes;
it is standard Postgres, was not exercised here, and nothing in the product depends on how you do it.

## Restore

```sh
# 1. a fresh cluster (or empty database) and the cluster-wide roles. The dump has no roles.
psql "$ADMIN_URL" -c "CREATE ROLE fw_app NOLOGIN"
psql "$ADMIN_URL" -c "CREATE ROLE fw_gateway LOGIN PASSWORD '...' IN ROLE fw_app"
psql "$ADMIN_URL" -c "CREATE DATABASE firewall"
# 2. load the dump
pg_restore --no-owner --exit-on-error --dbname="$NEW_OWNER_URL" firewall-2026-10-31.dump
# 3. nothing should be pending
fw --database-url "$NEW_OWNER_URL" migrate        # prints "migrations applied"
# 4. verify against the pinned key, not a key read from the restored database
fw --database-url "$NEW_OWNER_URL" audit verify --tenant <tenant> --public-key <pinned key>
# 5. point a gateway at it (as fw_gateway) and keep going; the chain continues
```

Order matters: the roles must exist before `pg_restore` (it grants to them), and `--exit-on-error` makes a
missing role a visible failure instead of a restored database nobody can use.

## The drill (what was actually run)

`deploy/backup-restore-drill.sh` does the following against throwaway databases and a second Postgres 16
cluster on another port, and exits non-zero at the first thing that goes wrong:

1. migrate a source database, seed it, run a gateway and make real traffic (a chat, an allowed tool call, a
   denied one);
2. `audit verify` the source against the pinned key;
3. `pg_dump`; initialize a **fresh cluster**; create the roles; `pg_restore`;
4. check the restored copy has the same record count and **the same chain head**;
5. `audit verify` the restored copy against the same pinned key;
6. check the restored database still enforces what the source did: `fw migrate` finds nothing pending, the
   gateway role cannot UPDATE or DELETE audit records, and with no tenant set it sees no rows;
7. start a gateway on the restored copy with the same API key; make a chat (allowed) and a call that must be
   denied; stop it with SIGTERM; check the chain grew and verifies, now across the restore;
8. edit one record of the restored copy and check that `audit verify` fails.

Last run (output in `docs/evidence/`): 10 records dumped and restored, same head, verified; extended to 17
records and verified with 2 signed checkpoints; the tampered copy failed with `BadHash at seq 10` and
`CheckpointMismatch at seq 10`.

```sh
SRC_ADMIN_URL='postgres://postgres@localhost:5432/postgres' deploy/backup-restore-drill.sh
```

(It needs the release binaries, Postgres 16 server binaries, and the right to run `initdb`; it uses the
`postgres` OS account when started as root.)

## What the drill does not show

- **Scale:** 10 records. The cost of a dump and of `audit verify` grows with the log; time them on a
  realistic copy before relying on a recovery-time figure.
- **Point-in-time recovery, replication, and a restore into a different major version** were not tried.
- **Detached partitions:** `fw partitions detach` keeps the data (the days become ordinary tables, not part of
  `decisions`), so a dump includes them. How `audit verify` treats a chain whose old days are detached, or
  archived and dropped by you, was not tested; check that before you rely on a retention policy.
- The Compose volume (`pgdata`) is not backed up by anything in the Compose file.

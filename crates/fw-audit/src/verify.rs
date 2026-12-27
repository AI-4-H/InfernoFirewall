//! `fw audit verify`: recompute the chain from the stored records and check it
//! against the signed checkpoints.
//!
//! What it detects (as long as the checkpoints and the pinned public key are
//! intact): an edited record (its hash no longer matches), a deleted record or
//! run of records in the middle (a gap, and a broken link), records inserted
//! out of order or forged without the chain (broken link), and a cut tail (a
//! signed checkpoint, or the head row, points past the last record).
//!
//! What the database alone cannot show: someone who can write to all of it can
//! cut a chain back to an earlier checkpoint, delete checkpoints, remove a
//! whole chain, or rewrite records and sign them again with another key.
//! Pinning the public key (`--public-key`) catches the last; the others need a
//! memory outside the database. That is an [`Anchor`]: where each chain ended
//! when it was last checked, in a file that `--anchor` reads and keeps up to
//! date. What was written after the last check is only as safe as before.

use std::collections::BTreeMap;

use futures_util::TryStreamExt;
use fw_store::{tenant_tx, PgPool};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::checkpoint::{key_id, message, verify_signature};
use crate::record::GENESIS;
use crate::rows::{from_row, COLUMNS};

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub tenant: Uuid,
    /// One node's chain, or all of the tenant's.
    pub node: Option<String>,
    /// Only records created in `[from, to)` (microseconds since the epoch).
    pub from_us: Option<i64>,
    pub to_us: Option<i64>,
    /// The public key checkpoints must be signed with.
    pub pinned_key: Option<[u8; 32]>,
    /// Where chains ended at an earlier check. Other tenants' are ignored.
    pub anchors: Vec<Anchor>,
}

/// Where one chain ended when it was found in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub tenant: Uuid,
    pub node: String,
    pub seq: i64,
    /// The hash of record `seq`, in hex.
    pub hash: String,
    /// The last record a signed checkpoint covered, if any did.
    pub checkpoint: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemKind {
    /// Records are missing between two sequence numbers.
    Gap,
    /// A record's `prev_hash` is not the previous record's hash.
    BrokenLink,
    /// A record's stored hash is not the hash of its contents.
    BadHash,
    /// A record has no (or a malformed) hash.
    Unchained,
    /// The first record does not start the chain.
    BadStart,
    BadSignature,
    UnexpectedKey,
    /// A checkpoint's hash differs from the record it names.
    CheckpointMismatch,
    /// A checkpoint names a record that is not there.
    TruncatedTail,
    /// The chain head row disagrees with the records.
    HeadMismatch,
    /// The chain is not the one an earlier check saw.
    AnchorMismatch,
}

#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub seq: Option<i64>,
    pub kind: ProblemKind,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NodeReport {
    pub node: String,
    pub records: u64,
    pub first_seq: Option<i64>,
    pub last_seq: Option<i64>,
    pub checkpoints_verified: u64,
    /// Where the chain ends, for the next check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<Anchor>,
    pub problems: Vec<Problem>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    pub tenant: Uuid,
    pub nodes: Vec<NodeReport>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.nodes.iter().all(|n| n.problems.is_empty())
    }
    pub fn problems(&self) -> usize {
        self.nodes.iter().map(|n| n.problems.len()).sum()
    }
    pub fn records(&self) -> u64 {
        self.nodes.iter().map(|n| n.records).sum()
    }
}

struct Cp {
    seq: i64,
    head: Vec<u8>,
    signature: Vec<u8>,
    key_id: String,
    public_key: Vec<u8>,
    created_us: i64,
}

pub async fn verify(pool: &PgPool, o: &VerifyOptions) -> Result<Report, String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut tx = tenant_tx(pool, o.tenant).await.map_err(|e| e.to_string())?;
    let nodes: Vec<String> = match &o.node {
        Some(n) => vec![n.clone()],
        None => sqlx::query_scalar(
            "SELECT node_id FROM decisions WHERE tenant_id = $1
             UNION SELECT node_id FROM checkpoints WHERE tenant_id = $1
             UNION SELECT node_id FROM audit_heads WHERE tenant_id = $1
             ORDER BY 1",
        )
        .bind(o.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(e)?,
    };
    // A chain that was there before and is gone has to be missed.
    let mut nodes = nodes;
    for a in o.anchors.iter().filter(|a| a.tenant == o.tenant) {
        if o.node.as_ref().is_none_or(|n| *n == a.node) && !nodes.contains(&a.node) {
            nodes.push(a.node.clone());
        }
    }
    let mut report = Report {
        tenant: o.tenant,
        nodes: Vec::new(),
    };
    for node in nodes {
        let r = verify_node(&mut tx, o, &node).await?;
        report.nodes.push(r);
    }
    tx.commit().await.map_err(e)?;
    Ok(report)
}

async fn verify_node(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    o: &VerifyOptions,
    node: &str,
) -> Result<NodeReport, String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut rep = NodeReport {
        node: node.to_string(),
        ..NodeReport::default()
    };
    let in_range = |us: i64| o.from_us.is_none_or(|f| us >= f) && o.to_us.is_none_or(|t| us < t);

    let cps: Vec<Cp> = sqlx::query(
        "SELECT seq, head_hash, signature, key_id, public_key, fw_to_micros(created_at) AS created_us
           FROM checkpoints WHERE tenant_id = $1 AND node_id = $2 ORDER BY seq",
    )
    .bind(o.tenant)
    .bind(node)
    .fetch_all(&mut **tx)
    .await
    .map_err(e)?
    .iter()
    .map(|r| Cp {
        seq: r.get("seq"),
        head: r.get("head_hash"),
        signature: r.get("signature"),
        key_id: r.get("key_id"),
        public_key: r.get("public_key"),
        created_us: r.get("created_us"),
    })
    .collect();
    let by_seq: BTreeMap<i64, &Cp> = cps.iter().map(|c| (c.seq, c)).collect();

    let mut sql = format!("SELECT {COLUMNS} FROM decisions WHERE tenant_id = $1 AND node_id = $2");
    if o.from_us.is_some() {
        sql.push_str(" AND created_at >= fw_from_micros($3)");
    }
    if o.to_us.is_some() {
        sql.push_str(&format!(
            " AND created_at < fw_from_micros(${})",
            if o.from_us.is_some() { 4 } else { 3 }
        ));
    }
    sql.push_str(" ORDER BY seq");
    let mut q = sqlx::query(&sql).bind(o.tenant).bind(node);
    if let Some(f) = o.from_us {
        q = q.bind(f);
    }
    if let Some(t) = o.to_us {
        q = q.bind(t);
    }

    let mut prev_seq: Option<i64> = None;
    let mut prev_stored_hash: Option<Vec<u8>> = None;
    let mut last_computed: Option<[u8; 32]> = None;
    let mut first: Option<(i64, Option<Vec<u8>>)> = None;
    let mut problems: Vec<Problem> = Vec::new();
    let mut problem = |seq: Option<i64>, kind: ProblemKind, detail: String| {
        problems.push(Problem { seq, kind, detail });
    };

    {
        let mut rows = q.fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(e)? {
            let st = from_row(&row).map_err(e)?;
            let seq = st.seq();
            rep.records += 1;
            rep.first_seq.get_or_insert(seq);
            rep.last_seq = Some(seq);
            if first.is_none() {
                first = Some((seq, st.stored_prev.clone()));
            }
            let computed = st.sealed.hash();
            let well_formed = st.stored_prev.as_deref().is_some_and(|p| p.len() == 32)
                && st.stored_hash.as_deref().is_some_and(|h| h.len() == 32);
            if !well_formed {
                problem(
                    Some(seq),
                    ProblemKind::Unchained,
                    "the record has no valid hash link".into(),
                );
            } else if st.stored_hash.as_deref() != Some(&computed[..]) {
                problem(
                    Some(seq),
                    ProblemKind::BadHash,
                    "the record does not match its stored hash (edited after it was written)"
                        .into(),
                );
            }
            if let Some(ps) = prev_seq {
                if seq != ps + 1 {
                    let (a, b) = (ps + 1, seq - 1);
                    problem(
                        Some(seq),
                        ProblemKind::Gap,
                        if a == b {
                            format!("record {a} is missing")
                        } else {
                            format!("records {a} to {b} are missing")
                        },
                    );
                } else if well_formed && st.stored_prev != prev_stored_hash {
                    problem(
                        Some(seq),
                        ProblemKind::BrokenLink,
                        "prev_hash is not the previous record's hash".into(),
                    );
                }
            }
            if let Some(cp) = by_seq.get(&seq) {
                if cp.head[..] != computed[..] {
                    problem(
                        Some(seq),
                        ProblemKind::CheckpointMismatch,
                        "the signed checkpoint for this record has a different hash".into(),
                    );
                }
            }
            prev_seq = Some(seq);
            prev_stored_hash = st.stored_hash.clone();
            last_computed = Some(computed);
        }
    }

    // Where the verified range begins.
    if let Some((seq, stored_prev)) = &first {
        if *seq == 1 {
            if stored_prev.as_deref() != Some(&GENESIS[..]) {
                problem(
                    Some(1),
                    ProblemKind::BadStart,
                    "the first record does not start from the genesis hash".into(),
                );
            }
        } else {
            let anchor: Option<Vec<u8>> = match by_seq.get(&(seq - 1)) {
                Some(cp) => Some(cp.head.clone()),
                None => sqlx::query_scalar(
                    "SELECT record_hash FROM decisions WHERE tenant_id = $1 AND node_id = $2 AND seq = $3",
                )
                .bind(o.tenant)
                .bind(node)
                .bind(seq - 1)
                .fetch_optional(&mut **tx)
                .await
                .map_err(e)?
                .flatten(),
            };
            match anchor {
                Some(a) if Some(&a) != stored_prev.as_ref() => problem(
                    Some(*seq),
                    ProblemKind::BrokenLink,
                    "the first record does not follow the record or checkpoint before it".into(),
                ),
                Some(_) => {}
                None => rep.notes.push(format!(
                    "the chain is verified from record {seq}; the {} record(s) before it are \
                     not in this database (archived, outside the range, or removed) and cannot be checked",
                    seq - 1
                )),
            }
        }
    }

    // Checkpoints.
    let mut keys = std::collections::BTreeSet::new();
    for cp in &cps {
        if !in_range(cp.created_us) {
            continue;
        }
        keys.insert(cp.key_id.clone());
        let msg = message(o.tenant, node, cp.seq, &cp.head, cp.created_us);
        if cp.key_id != key_id(&cp.public_key)
            || !verify_signature(&cp.public_key, &msg, &cp.signature)
        {
            problem(
                Some(cp.seq),
                ProblemKind::BadSignature,
                "the checkpoint signature does not verify".into(),
            );
            continue;
        }
        if let Some(pin) = &o.pinned_key {
            if cp.public_key[..] != pin[..] {
                problem(
                    Some(cp.seq),
                    ProblemKind::UnexpectedKey,
                    format!("signed by key {} which is not the pinned key", cp.key_id),
                );
                continue;
            }
        }
        rep.checkpoints_verified += 1;
        let beyond = rep.last_seq.is_none_or(|l| cp.seq > l);
        if beyond {
            problem(
                Some(cp.seq),
                ProblemKind::TruncatedTail,
                format!(
                    "a signed checkpoint covers record {} but the last record is {}",
                    cp.seq,
                    rep.last_seq.map_or("absent".to_string(), |l| l.to_string())
                ),
            );
        }
    }
    if keys.len() > 1 {
        rep.notes.push(format!(
            "checkpoints were signed with {} different keys (key rotation)",
            keys.len()
        ));
    }
    if cps.is_empty() && rep.records > 0 {
        rep.notes.push(
            "there are no signed checkpoints for this chain, so deletion of its tail cannot be detected"
                .into(),
        );
    }

    // What an earlier check saw.
    let known = o
        .anchors
        .iter()
        .find(|a| a.tenant == o.tenant && a.node == node);
    if let Some(a) = known {
        let row = sqlx::query(
            "SELECT (SELECT max(seq) FROM decisions WHERE tenant_id = $1 AND node_id = $2) AS last,
                    (SELECT record_hash FROM decisions
                      WHERE tenant_id = $1 AND node_id = $2 AND seq = $3) AS hash",
        )
        .bind(o.tenant)
        .bind(node)
        .bind(a.seq)
        .fetch_one(&mut **tx)
        .await
        .map_err(e)?;
        let last: Option<i64> = row.get("last");
        match row.get::<Option<Vec<u8>>, _>("hash") {
            Some(h) if hex::encode(&h) != a.hash => problem(
                Some(a.seq),
                ProblemKind::AnchorMismatch,
                "the record is not the one an earlier check saw".into(),
            ),
            Some(_) => {}
            None if last.is_none_or(|l| l < a.seq) => problem(
                Some(a.seq),
                ProblemKind::TruncatedTail,
                format!(
                    "an earlier check saw record {} but the last record is {}",
                    a.seq,
                    last.map_or("absent".to_string(), |l| l.to_string())
                ),
            ),
            None => rep.notes.push(format!(
                "record {}, where an earlier check ended, is not in this database any more \
                 (archived or removed), so the chain cannot be compared with it",
                a.seq
            )),
        }
        let signed = cps.last().map(|c| c.seq);
        if a.checkpoint.is_some_and(|c| signed.is_none_or(|s| s < c)) {
            problem(
                a.checkpoint,
                ProblemKind::AnchorMismatch,
                "an earlier check saw a signed checkpoint for this record, which is gone".into(),
            );
        }
    }
    if o.to_us.is_none() {
        rep.end = match (rep.last_seq, last_computed) {
            (Some(seq), Some(hash)) => Some(Anchor {
                tenant: o.tenant,
                node: node.to_string(),
                seq,
                hash: hex::encode(hash),
                checkpoint: cps.last().map(|c| c.seq),
            }),
            _ => None,
        };
    }

    // The head row, when the whole chain is being checked.
    if o.to_us.is_none() {
        let head = sqlx::query(
            "SELECT seq, head_hash FROM audit_heads WHERE tenant_id = $1 AND node_id = $2",
        )
        .bind(o.tenant)
        .bind(node)
        .fetch_optional(&mut **tx)
        .await
        .map_err(e)?;
        match (head, rep.last_seq) {
            (Some(h), Some(last)) => {
                let hseq: i64 = h.get("seq");
                let hhash: Vec<u8> = h.get("head_hash");
                if hseq != last {
                    problem(
                        Some(last),
                        ProblemKind::HeadMismatch,
                        format!("the chain head says record {hseq} but the last record is {last}"),
                    );
                } else if last_computed.is_some_and(|c| c[..] != hhash[..]) {
                    problem(
                        Some(last),
                        ProblemKind::HeadMismatch,
                        "the chain head hash is not the last record's hash".into(),
                    );
                }
            }
            (Some(h), None) if h.get::<i64, _>("seq") > 0 => problem(
                None,
                ProblemKind::HeadMismatch,
                format!(
                    "the chain head says record {} but there are no records",
                    h.get::<i64, _>("seq")
                ),
            ),
            _ => {}
        }
    }
    rep.problems = problems;
    Ok(rep)
}

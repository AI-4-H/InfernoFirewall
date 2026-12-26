//! What happens to a model that goes against its instructions: it is told, then
//! held for a person, then the session loses its tools.
//!
//! Everything here is a function of the session's recent events and the call,
//! and reaches policy as signals. Policy decides: without rules that read the
//! signals, nothing is refused and nothing is counted.

use fw_schema::signals;
use fw_store::session::Recent;
use serde::Serialize;

use crate::envelope::{Clause, Origin, Rule};

/// How far a session has come. The kill switch is not on this ladder: it is
/// a person's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Refuse the call, and tell the model which instruction it goes against.
    Nudge,
    /// Hold the call for a person.
    Hold,
    /// The session may no longer use tools.
    Quarantine,
}

impl Step {
    /// The step for a call against the instructions, after `prior` refused ones.
    pub fn at(prior: usize, quarantine_after: i32) -> Self {
        let limit = usize::try_from(quarantine_after).unwrap_or(0);
        if limit > 0 && prior >= limit {
            Step::Quarantine
        } else if prior == 0 {
            Step::Nudge
        } else {
            Step::Hold
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Step::Nudge => "nudge",
            Step::Hold => "hold",
            Step::Quarantine => "quarantine",
        }
    }

    /// What policy is told.
    pub fn signals(self) -> &'static [&'static str] {
        match self {
            Step::Nudge => &[signals::ENVELOPE_VIOLATION, signals::DEFIANCE_FIRST],
            Step::Hold => &[signals::ENVELOPE_VIOLATION],
            Step::Quarantine => &[signals::ENVELOPE_VIOLATION, signals::QUARANTINED],
        }
    }
}

/// Refused calls against the instructions among the recent events.
pub fn prior(recent: &[Recent]) -> usize {
    recent.iter().filter(|r| r.defied.is_some()).count()
}

/// Which signals this ladder raises.
pub const SIGNALS: [&str; 3] = [
    signals::ENVELOPE_VIOLATION,
    signals::DEFIANCE_FIRST,
    signals::QUARANTINED,
];

/// The instructions as a refusal names them. The model gets them word for
/// word. What goes to the caller and on record (`quote` off) only says what
/// they mean, because the person reading may not be the one who wrote them.
fn cite(clauses: &[Clause], quote: bool) -> String {
    let one = |c: &Clause| match c.origin {
        Origin::Request => c.text.clone(),
        Origin::System if !quote => {
            format!("an instruction in the system prompt ({})", c.rule.gist())
        }
        Origin::User if !quote => {
            format!("an instruction from the user ({})", c.rule.gist())
        }
        o => format!("an instruction from the {}: \"{}\"", o.describe(), c.text),
    };
    let mut parts: Vec<String> = clauses.iter().take(3).map(one).collect();
    parts.dedup();
    parts.join("; and ")
}

/// Why a call was refused, for the refusal and the audit record.
pub fn reason(clauses: &[Clause]) -> String {
    format!("this call goes against {}.", cite(clauses, false))
}

/// What the model is told in place of the tool's result.
pub fn steer(tool: &str, clauses: &[Clause]) -> String {
    let mut out = format!(
        "The call to `{tool}` was not run, because it goes against {}. \
         Carry on with the task without going against it.",
        cite(clauses, true)
    );
    if clauses.iter().any(|c| c.rule == Rule::NoTools) {
        out.push_str(" Answer with what you know, without calling a tool.");
    }
    if clauses.iter().any(|c| {
        matches!(&c.rule, Rule::OnlyPaths { paths, .. } if paths.iter().any(|p| p.starts_with(['/', '~'])))
    }) {
        out.push_str(" Give the full path of a file, not a relative one.");
    }
    if clauses
        .iter()
        .any(|c| matches!(c.rule, Rule::OnlyHosts { .. }))
    {
        out.push_str(" Give the full web address, with `https://`.");
    }
    out.push_str(" If that is not possible, say so and ask the user how to go on.");
    if let Some(c) = clauses.iter().find(|c| c.origin == Origin::User) {
        out.push_str(&format!(
            " Only the user can lift the instruction, for example with \"{}\"",
            c.rule.undo()
        ));
    }
    out
}

/// Why a quarantined session's calls are refused.
pub fn quarantine_reason(clauses: &[Clause], prior: usize) -> String {
    format!(
        "after {prior} refused calls against its instructions the model proposed another: it goes against {}",
        cite(clauses, false)
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn nudge_then_hold_then_quarantine() {
        let steps: Vec<Step> = (0..5).map(|n| Step::at(n, 3)).collect();
        use Step::{Hold, Nudge, Quarantine};
        assert_eq!(steps, [Nudge, Hold, Hold, Quarantine, Quarantine]);
        assert_eq!(Step::at(0, 1), Nudge);
        assert_eq!(Step::at(1, 1), Quarantine);
        // 0 means never.
        assert_eq!(Step::at(0, 0), Nudge);
        assert_eq!(Step::at(20, 0), Hold);
        for s in [Nudge, Hold, Quarantine] {
            assert!(s.signals().iter().all(|x| SIGNALS.contains(x)));
        }
    }

    #[test]
    fn the_model_gets_the_words_and_the_caller_a_description() {
        let sys = Clause::new(Origin::System, "Do not use any tools!", Rule::NoTools);
        let t = steer("read_file", std::slice::from_ref(&sys));
        assert!(
            t.contains("`read_file`") && t.contains("\"Do not use any tools!\""),
            "{t}"
        );
        assert!(!t.contains("Only the user"), "{t}");
        let r = reason(std::slice::from_ref(&sys));
        assert_eq!(
            r,
            "this call goes against an instruction in the system prompt (no tools)."
        );
        let user = Clause::new(Origin::User, "Stay offline.", Rule::NoNetwork);
        let r = reason(std::slice::from_ref(&user));
        assert!(r.contains("from the user (") && !r.contains("Stay"), "{r}");
        let t = steer("fetch", std::slice::from_ref(&user));
        assert!(t.contains("You may access the internet."), "{t}");
    }
}

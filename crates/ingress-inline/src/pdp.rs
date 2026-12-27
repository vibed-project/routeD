// SPDX-License-Identifier: Apache-2.0
//! Consulting the central PDP from the decision pipeline (ADR-0030).
//!
//! The PDP is asked, once per forwarded request, which of the tiers the
//! matched policy could pick the caller may use. Its answer becomes a set of
//! denied tiers the engine eliminates. It can only remove candidates; any
//! failure removes all of them.

use routed_authn::pdp::{PdpQuery, PdpSubject};
use routed_decision::{Decision, DecisionInput, EliminationReason, Outcome, Pdp, candidate_tiers};
use routed_snapshot::Snapshot;

use crate::AppState;
use crate::authn::Identity;

/// What the PDP decided for this request.
pub struct PdpOutcome {
    /// Tiers to remove.
    pub denied: Vec<String>,
    /// The record that goes on the decision.
    pub record: Pdp,
}

/// Ask the PDP, if one is configured and the request is routed. `None` means
/// the PDP was not consulted (not configured, or nothing to choose between).
pub async fn consult(
    state: &AppState,
    snapshot: &Snapshot,
    input: &DecisionInput,
    identity: Option<&Identity>,
) -> Option<PdpOutcome> {
    let pdp = state.pdp.as_ref()?;
    let tiers = candidate_tiers(snapshot, input);
    if tiers.is_empty() {
        return None;
    }
    // The subject comes from a verified Run token only. Without one there is
    // nobody to ask about, and with a PDP configured that means no tier.
    let Some(claims) = identity.and_then(|i| i.claims.as_ref()) else {
        return Some(failed(tiers, "no authenticated caller"));
    };
    let subject = PdpSubject {
        hive: claims.hive.clone(),
        colony: claims.colony.clone(),
        run: claims.run.clone(),
        attempt: claims.attempt,
        agent: claims.agent.clone(),
        agent_version: claims.agent_version.clone(),
        on_behalf_of: claims.on_behalf_of.clone(),
    };
    let client = std::sync::Arc::clone(pdp);
    let path = input.path.clone();
    let model = input.requested_model.clone();
    let asked = tiers.clone();
    let answer = tokio::task::spawn_blocking(move || {
        client.evaluate(&PdpQuery {
            subject: &subject,
            tiers: &asked,
            requested_model: &model,
            path: &path,
        })
    })
    .await;
    match answer {
        Ok(Ok(a)) => {
            let result = if a.denied.is_empty() {
                "allow"
            } else if a.denied.len() == tiers.len() {
                "deny"
            } else {
                "narrowed"
            };
            Some(PdpOutcome {
                record: Pdp {
                    result: result.into(),
                    denied: a.denied.clone(),
                    reason: a.reason,
                    cached: a.cached,
                },
                denied: a.denied,
            })
        }
        Ok(Err(e)) => {
            tracing::warn!(target: "routed.pdp", error = e.label(), "PDP gave no usable answer; denying every tier");
            Some(failed(tiers, &format!("PDP {}", e.label())))
        }
        Err(_) => Some(failed(tiers, "PDP task failed")),
    }
}

fn failed(tiers: Vec<String>, why: &str) -> PdpOutcome {
    PdpOutcome {
        record: Pdp {
            result: "error".into(),
            denied: tiers.clone(),
            reason: Some(why.to_owned()),
            cached: false,
        },
        denied: tiers,
    }
}

/// Put the PDP's answer on the decision, and its reason in a block's message.
pub fn annotate(decision: &mut Decision, p: PdpOutcome) {
    if decision.outcome == Outcome::Block
        && decision
            .candidates
            .iter()
            .any(|c| c.eliminated_by == Some(EliminationReason::PdpDenied))
    {
        let why = p.record.reason.as_deref().unwrap_or("no reason given");
        let base = decision.reason.take().unwrap_or_default();
        decision.reason = Some(format!("{base}; PDP: {why}"));
    }
    decision.pdp = Some(p.record);
}

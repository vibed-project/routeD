// SPDX-License-Identifier: Apache-2.0
//! Offline verification of hiveD Run tokens (ADR-0028).
//!
//! A Run token is a PASETO v4.public token the Keeper signs. This crate checks
//! one against a set of trusted public keys without calling anyone: the keys
//! are configured, or fetched from the Keeper's `/.well-known/hived-keys.json`
//! and refreshed in the background. It knows nothing about HTTP serving; the
//! ingress wraps it in its `Authenticator` seam (ADR-0020).
//!
//! [`pdp`] is the optional client for a central policy decision point (`OpenID`
//! `AuthZEN`, ADR-0030).

// Test code (and the `test-util` helpers other crates use in their tests) may unwrap.
#![cfg_attr(
    any(test, feature = "test-util"),
    allow(clippy::unwrap_used, clippy::expect_used)
)]

pub mod keys;
pub mod paseto;
pub mod pdp;
pub mod runtoken;
pub mod tls;

pub use keys::{KeyError, KeySet, KeySources, KeyStore, PublicKey, key_id};
pub use runtoken::{
    AUDIENCE, CLOCK_SKEW, Denial, KEEPER_ISSUER, Person, RunClaims, RunTokenVerifier,
};
pub use tls::TrustRoots;

// SPDX-License-Identifier: Apache-2.0
//! Optional SPIFFE workload identity (ADR-0029).
//!
//! With a Workload API socket and a trust domain configured, routeD serves
//! over mTLS with its X.509-SVID, authorizes callers by SPIFFE ID from an
//! allowlist, and accepts JWT-SVIDs on the decision API. Nothing here is
//! linked into the request path unless that is configured.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod auth;
pub mod id;
pub mod jwt;
pub mod workload;

pub use auth::{JWT_AUDIENCE, SpiffeAuthenticator};
pub use id::{IdError, SpiffeId};
pub use jwt::{JwtBundles, JwtError};
pub use workload::{SpiffeError, SpiffeSource};

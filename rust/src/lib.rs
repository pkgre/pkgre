//! Declarative Cargo registry validation and rendering.

pub mod accepted_ref;
pub mod archive;
pub mod artifact;
pub mod category;
pub mod check;
pub mod download;
mod gitlinks;
pub mod http_response;
pub mod import;
pub mod index;
mod isolation;
pub mod lock;
pub mod migrate;
pub mod package;
pub mod policy;
pub mod projection;
pub mod render;
pub mod reproduce;
pub mod request_target;
pub mod schema;
pub mod self_publish;
pub mod serve;
pub mod transition;
pub mod update;

/// A two-registry catalog whose retained routes share one object, for the object-store and
/// serving tests; each test uses part of it.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/unit/shared_digest/mod.rs"]
pub(crate) mod shared_digest;

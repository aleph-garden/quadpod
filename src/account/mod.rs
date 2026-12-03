//! The owner's account: credentials, sessions and app approvals.
//!
//! Every account record is a triple in one named graph, [`GRAPH`], and this
//! module is the only place that names that graph or queries it. The graph
//! belongs to the `urn:quadpod:` namespace, which no request path resolves to
//! (`crate::space`), so no LDP request reads or writes an account record,
//! whatever rights its agent holds.

/// The named graph that holds every account record.
pub const GRAPH: &str = "urn:quadpod:account";

//! The HTTP layer's tests. They live in the crate because they reach private
//! items of `http` (`classify`, `accept_write`, `put_status`,
//! `allowed_methods`, `wac_allow_value`), which an integration binary under
//! `tests/` cannot see. Each file below is one subject; [`fixture`] holds the
//! `Fixture` and everything more than one of them needs.

mod fixture;

mod account;
mod account_page;
mod acl;
mod acl_links;
mod blobs;
mod browser;
mod conditionals;
mod containers;
mod cors_options;
mod credentials;
mod datasets;
mod events;
mod formats;
mod oidc;
mod passkey;
mod patch;
mod paths;
mod rdf12;
mod setup;
mod shapes;
mod sign_in;
mod slash_pairs;
mod wac;
mod well_known;

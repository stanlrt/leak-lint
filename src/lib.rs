//! Finds personal data in a source tree before it is published.
//!
//! Every failure is an error, never a clean result: an unreadable file, an
//! empty denylist or a pattern that gives up all stop the scan.

pub mod cli;
pub mod config;
pub mod deny;
pub mod sarif;
pub mod scan;
pub mod secrets;
pub mod shapes;
mod text;

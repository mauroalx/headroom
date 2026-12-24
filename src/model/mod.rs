//! Strongly typed domain model shared by collectors, the analysis engine,
//! rules, renderers and storage. Everything here is plain data and
//! serializable; behavior lives in the engine and rules.

mod finding;
mod host;
mod review;
mod sample;

pub use finding::*;
pub use host::*;
pub use review::*;
pub use sample::*;

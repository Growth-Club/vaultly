//! Vaultly — agent-first encrypted credential manager.
//! Rust port of the TypeScript implementation (file-format compatible).

pub mod approval;
pub mod capability;
pub mod crypto;
pub mod deploy;
pub mod engine;
pub mod env_names;
pub mod error;
pub mod exec_pins;
pub mod fingerprint;
pub mod generate;
pub mod keychain;
pub mod master_password;
pub mod output_guard;
pub mod pattern_index;
pub mod pause;
pub mod phone;
pub mod platform;
pub mod policy;
pub mod receipt;
pub mod review;
pub mod sandbox;
pub mod scrubber;
#[cfg(test)]
mod test_support;
pub mod vault;

pub use deploy::{DeploymentProvider, DeploymentResult, DeploymentTarget};
pub use engine::{urlencode, ApiResult, DeployOptions, RunOptions, RunResult, VaultEngine};
pub use error::VaultError;
pub use policy::{AgentPolicy, AllowedOperations, AllowedVaults, Caller, CallerContext, Operation};

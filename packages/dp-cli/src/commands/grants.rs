//! `--grants FILE [--profile NAME] [--scope DIM=VALUE]…` for tenant AuthZ
//! (e.g. OS20 profiles from the `@2key/catalog-os20` export).

use std::path::PathBuf;

use clap::Args;
use dp_rust_sdk::{load_grants, narrow_grants, parse_scope_pairs, Capability};

#[derive(Args, Debug, Default, Clone)]
pub struct GrantArgs {
    /// Tenant grants: a JSON capability array, or a catalog export with
    /// `profiles` (pick one with --profile)
    #[arg(long, value_name = "FILE")]
    pub grants: Option<PathBuf>,
    /// Profile name inside the --grants catalog (e.g. package_maintainer)
    #[arg(long, requires = "grants")]
    pub profile: Option<String>,
    /// Narrow an open ("") dimension, e.g. --scope org=@acme (repeatable)
    #[arg(long = "scope", value_name = "DIM=VALUE", requires = "grants")]
    pub scope: Vec<String>,
}

impl GrantArgs {
    /// The narrowed grants, or `None` when no --grants was given.
    pub fn load(&self) -> dp_rust_sdk::Result<Option<Vec<Capability>>> {
        let Some(path) = &self.grants else {
            return Ok(None);
        };
        let grants = load_grants(path, self.profile.as_deref())?;
        let pairs = parse_scope_pairs(&self.scope)?;
        Ok(Some(narrow_grants(grants, &pairs)))
    }
}

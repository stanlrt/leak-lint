//! The TOML config: what this repository is allowed to contain.

use std::collections::HashMap;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Files where the numeric-ID layer and patterns marked `skip_ignored` do not run.
    pub ignore: Vec<String>,
    pub allow: Allow,
    /// Hosts whose links give access to something, such as chat invites.
    pub denied_urls: Vec<DeniedUrl>,
    /// Extra layers of this repository.
    pub patterns: Vec<Pattern>,
    /// SHA-256 by path of each binary file that may be published.
    pub binaries: HashMap<String, String>,
    pub secrets: SecretRules,
}

/// Changes to the built-in rules for API keys, tokens and passwords.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretRules {
    /// Rules that do not run, by name.
    pub ignore_rules: Vec<String>,
    /// Regexes for values that look like a secret and are none.
    pub ignore_values: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Allow {
    /// People credited in public.
    pub names: Vec<String>,
    pub email_domains: Vec<String>,
    pub emails: Vec<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub mac_prefixes: Vec<String>,
    pub urls: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeniedUrl {
    /// A host, or `*.host` for its subdomains.
    pub host: String,
    /// A regex for the path. Without one, any path but `/` counts.
    pub path: Option<String>,
    /// The path starts with a phone number, and a made-up number is fine.
    #[serde(default)]
    pub phone_path: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    pub layer: String,
    /// A line is a finding when a match of any of these is found.
    pub any: Vec<String>,
    /// The match must also match each of these.
    #[serde(default)]
    pub require: Vec<String>,
    #[serde(default)]
    pub skip_ignored: bool,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| format!("The config is not valid: {error}"))
    }

    pub fn ignored(&self) -> Result<GlobSet, String> {
        let mut set = GlobSetBuilder::new();
        for pattern in &self.ignore {
            let glob = GlobBuilder::new(pattern).literal_separator(true).build();
            set.add(glob.map_err(|error| error.to_string())?);
        }
        set.build().map_err(|error| error.to_string())
    }
}

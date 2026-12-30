//! Deployment-local typed feature flags, off by default.
//!
//! Flags come from the `FEATURE_FLAGS` environment variable as a comma-separated
//! list of `name=true` or `name=false` entries. Example:
//! `FEATURE_FLAGS=beta_checkout=true,new_ui=false`.
//!
//! Invariants:
//! - A flag is on only when the deployment explicitly sets `name=true`.
//! - Invalid configuration is an error at load time. It is never partially applied
//!   or treated as enabled. The application should refuse to start on error.
//! - No database, network, cache, file or global mutable state. Values are fixed at
//!   construction, so changing a flag requires a restart.
//! - Configured names unknown to the binary are accepted and ignored, so old and new
//!   binaries can share one environment during rolling deploys.
//! - Flags are deployment-wide, not per tenant or per user. Never use a flag for
//!   authentication, authorization or tenant isolation decisions.
//! - Error values never echo configuration content, only the entry index.

use std::collections::BTreeMap;
use std::env::VarError;
use thiserror::Error;

pub const ENV_VAR: &str = "FEATURE_FLAGS";
pub const MAX_FLAGS: usize = 256;
pub const MAX_SPEC_BYTES: usize = 16 * 1024;

const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FlagError {
    #[error("FEATURE_FLAGS is not valid UTF-8")]
    NotUnicode,
    #[error("FEATURE_FLAGS is too large")]
    TooLarge,
    #[error("FEATURE_FLAGS entry {index} must be name=true or name=false")]
    InvalidEntry { index: usize },
    #[error("FEATURE_FLAGS entry {index} repeats a flag")]
    Duplicate { index: usize },
}

/// A flag name checked at compile time when declared as a `const`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flag(&'static str);

impl Flag {
    /// Panics on an invalid name. Declare flags as `const` items so that an invalid
    /// name becomes a compile error instead of a runtime panic.
    pub const fn new(name: &'static str) -> Self {
        assert!(valid_name(name), "invalid feature flag name");
        Self(name)
    }

    pub const fn name(self) -> &'static str {
        self.0
    }
}

/// Immutable snapshot of deployment configuration. The default has every flag off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureFlags {
    values: BTreeMap<String, bool>,
}

impl FeatureFlags {
    /// Parses a `FEATURE_FLAGS`-style specification. Blank input disables everything.
    pub fn parse(spec: &str) -> Result<Self, FlagError> {
        if spec.len() > MAX_SPEC_BYTES {
            return Err(FlagError::TooLarge);
        }
        if spec.trim().is_empty() {
            return Ok(Self::default());
        }

        let mut values = BTreeMap::new();
        for (index, entry) in spec.split(',').enumerate() {
            if index >= MAX_FLAGS {
                return Err(FlagError::TooLarge);
            }
            let (name, on) = parse_entry(entry).ok_or(FlagError::InvalidEntry { index })?;
            if values.insert(name.to_owned(), on).is_some() {
                return Err(FlagError::Duplicate { index });
            }
        }
        Ok(Self { values })
    }

    /// Reads `FEATURE_FLAGS`. An absent variable disables everything.
    pub fn from_env() -> Result<Self, FlagError> {
        from_var(std::env::var(ENV_VAR))
    }

    /// Returns true only when the deployment explicitly enabled the flag.
    pub fn is_enabled(&self, flag: Flag) -> bool {
        self.values.get(flag.name()) == Some(&true)
    }

    /// Names configured as true, in ascending order. Intended for startup logging.
    pub fn enabled(&self) -> impl Iterator<Item = &str> {
        self.values
            .iter()
            .filter(|(_, on)| **on)
            .map(|(name, _)| name.as_str())
    }
}

/// Separated from `from_env` so the environment handling can be tested without
/// mutating the process environment.
fn from_var(value: Result<String, VarError>) -> Result<FeatureFlags, FlagError> {
    match value {
        Ok(spec) => FeatureFlags::parse(&spec),
        Err(VarError::NotPresent) => Ok(FeatureFlags::default()),
        Err(VarError::NotUnicode(_)) => Err(FlagError::NotUnicode),
    }
}

/// Returns `None` for any malformed entry, including empty entries.
fn parse_entry(entry: &str) -> Option<(&str, bool)> {
    let (name, value) = entry.trim().split_once('=')?;
    let name = name.trim();
    if !valid_name(name) {
        return None;
    }
    match value.trim() {
        "true" => Some((name, true)),
        "false" => Some((name, false)),
        _ => None,
    }
}

/// Matches `^[a-z][a-z0-9_]{0,63}$`. Written as a `while` loop so it works in `const fn`.
const fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let byte = bytes[i];
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const BETA_CHECKOUT: Flag = Flag::new("beta_checkout");
    const NEW_UI: Flag = Flag::new("new_ui");

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn snapshot_is_send_sync_clone() {
        assert_send_sync::<FeatureFlags>();
        let flags = FeatureFlags::parse("a=true").expect("valid");
        assert_eq!(flags.clone(), flags);
    }

    #[test]
    fn default_and_empty_spec_disable_everything() {
        for flags in [
            FeatureFlags::default(),
            FeatureFlags::parse("").expect("empty"),
            FeatureFlags::parse("  \n").expect("blank"),
        ] {
            assert!(!flags.is_enabled(BETA_CHECKOUT));
            assert!(!flags.is_enabled(NEW_UI));
            assert_eq!(flags.enabled().count(), 0);
        }
    }

    #[test]
    fn explicit_values_are_respected() {
        let flags = FeatureFlags::parse("beta_checkout=true,new_ui=false").expect("valid");
        assert!(flags.is_enabled(BETA_CHECKOUT));
        assert!(!flags.is_enabled(NEW_UI));
        assert!(!flags.is_enabled(Flag::new("missing_flag")));
        assert_eq!(flags.enabled().collect::<Vec<_>>(), ["beta_checkout"]);
    }

    #[test]
    fn whitespace_around_entries_names_and_values_is_trimmed() {
        let flags = FeatureFlags::parse(" a = true , b=false ").expect("valid");
        assert!(flags.is_enabled(Flag::new("a")));
        assert!(!flags.is_enabled(Flag::new("b")));
    }

    #[test]
    fn rejects_malformed_entries_with_index() {
        let cases = [
            ("a", 0),
            ("a=", 0),
            ("=true", 0),
            ("a=1", 0),
            ("a=yes", 0),
            ("a=True", 0),
            ("a=true,", 1),
            (",a=true", 0),
            ("a=true,,b=true", 1),
            ("a=true=false", 0),
        ];
        for (spec, index) in cases {
            assert_eq!(
                FeatureFlags::parse(spec),
                Err(FlagError::InvalidEntry { index }),
                "spec {spec:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_names_in_config() {
        for spec in [
            "BadName=true".to_owned(),
            "private.path=true".to_owned(),
            "1abc=true".to_owned(),
            format!("{}=true", "a".repeat(65)),
            "a b=true".to_owned(),
            "caf\u{e9}=true".to_owned(),
        ] {
            assert_eq!(
                FeatureFlags::parse(&spec),
                Err(FlagError::InvalidEntry { index: 0 }),
                "spec {spec:?}"
            );
        }
        for name in ["a".repeat(64), "a".to_owned()] {
            let flags = FeatureFlags::parse(&format!("{name}=true")).expect("valid");
            // Leaking a test-only name is acceptable; Flag requires a 'static str.
            let flag = Flag::new(Box::leak(name.into_boxed_str()));
            assert!(flags.is_enabled(flag));
        }
    }

    #[test]
    fn rejects_duplicates() {
        assert_eq!(
            FeatureFlags::parse("a=true,a=true"),
            Err(FlagError::Duplicate { index: 1 })
        );
        assert_eq!(
            FeatureFlags::parse("a=true,b=false,a=false"),
            Err(FlagError::Duplicate { index: 2 })
        );
    }

    #[test]
    fn bounds_are_enforced() {
        let too_long = "a=true,".repeat(MAX_SPEC_BYTES / 7 + 1);
        assert!(too_long.len() > MAX_SPEC_BYTES);
        assert_eq!(FeatureFlags::parse(&too_long), Err(FlagError::TooLarge));

        let entries = |count: usize| -> String {
            (0..count)
                .map(|i| format!("f{i}=true"))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(
            FeatureFlags::parse(&entries(MAX_FLAGS + 1)),
            Err(FlagError::TooLarge)
        );
        let accepted = FeatureFlags::parse(&entries(MAX_FLAGS)).expect("256 entries");
        assert_eq!(accepted.enabled().count(), MAX_FLAGS);

        let padded = |length: usize| format!("{:<length$}", "a=true");
        assert!(FeatureFlags::parse(&padded(MAX_SPEC_BYTES)).is_ok());
        assert_eq!(
            FeatureFlags::parse(&padded(MAX_SPEC_BYTES + 1)),
            Err(FlagError::TooLarge)
        );
    }

    #[test]
    fn invalid_config_never_partially_applies() {
        assert_eq!(
            FeatureFlags::parse("a=true,b=oops"),
            Err(FlagError::InvalidEntry { index: 1 })
        );
    }

    #[test]
    fn from_var_handles_absent_invalid_and_present() {
        let absent = from_var(Err(VarError::NotPresent)).expect("absent is fine");
        assert_eq!(absent.enabled().count(), 0);

        let not_unicode = from_var(Err(VarError::NotUnicode(std::ffi::OsString::from("x"))));
        assert_eq!(not_unicode, Err(FlagError::NotUnicode));

        let present = from_var(Ok("a=true".to_owned())).expect("valid");
        assert!(present.is_enabled(Flag::new("a")));

        assert_eq!(
            from_var(Ok("a=maybe".to_owned())),
            Err(FlagError::InvalidEntry { index: 0 })
        );
    }

    #[test]
    fn flag_new_validates_names() {
        assert_eq!(BETA_CHECKOUT.name(), "beta_checkout");
    }

    #[test]
    #[should_panic(expected = "invalid feature flag name")]
    fn flag_new_rejects_empty_name() {
        let _ = Flag::new(std::hint::black_box(""));
    }

    #[test]
    #[should_panic(expected = "invalid feature flag name")]
    fn flag_new_rejects_uppercase_name() {
        let _ = Flag::new(std::hint::black_box("BadName"));
    }

    #[test]
    #[should_panic(expected = "invalid feature flag name")]
    fn flag_new_rejects_dotted_name() {
        let _ = Flag::new(std::hint::black_box("a.b"));
    }

    #[test]
    #[should_panic(expected = "invalid feature flag name")]
    fn flag_new_rejects_overlong_name() {
        let name: &'static str = Box::leak("a".repeat(65).into_boxed_str());
        let _ = Flag::new(std::hint::black_box(name));
    }

    #[test]
    fn unknown_configured_names_are_ignored_not_errors() {
        let flags = FeatureFlags::parse("future_flag=true").expect("unknown names are accepted");
        assert!(!flags.is_enabled(BETA_CHECKOUT));
    }

    #[test]
    fn errors_do_not_echo_configuration() {
        let error = FeatureFlags::parse("secret_value=oops").expect_err("invalid value");
        let message = error.to_string();
        assert!(!message.contains("secret_value"));
        assert!(!message.contains("oops"));
    }
}

//! Tenant grants for credentials: a JSON CapabilitySet, or one profile of a
//! tenant catalog export (`{ "profiles": [{ "profile", "permissions" }] }`,
//! e.g. `@2key/catalog-os20`), narrowed at issue time.
//!
//! Narrowing (`--scope org=@acme`) fills a dimension the grant leaves open
//! (`""`) with a concrete value. A dimension the grant does not mention stays
//! unrestricted, and a deny with an empty scope keeps denying everywhere.

use std::path::Path;

use dp_rust::Capability;
use serde_json::Value;

use crate::error::{Error, Result};

/// Grants from [path]: an array of capabilities, or [profile] of a catalog.
pub fn load_grants(path: &Path, profile: Option<&str>) -> Result<Vec<Capability>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| Error::admin(format!("grants file {}: {e}", path.display())))?;
    let doc: Value = serde_json::from_str(&raw)
        .map_err(|e| Error::admin(format!("grants file {}: {e}", path.display())))?;
    grants_from_value(&doc, profile)
}

pub fn grants_from_value(doc: &Value, profile: Option<&str>) -> Result<Vec<Capability>> {
    let list = match (doc, profile) {
        (Value::Array(_), None) => doc.clone(),
        (Value::Array(_), Some(_)) => {
            return Err(Error::admin(
                "--profile needs a catalog file with `profiles`, not a capability array",
            ))
        }
        (Value::Object(map), Some(name)) => {
            let profiles = map
                .get("profiles")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::admin("catalog file has no `profiles`"))?;
            profiles
                .iter()
                .find(|p| p.get("profile").and_then(Value::as_str) == Some(name))
                .and_then(|p| p.get("permissions"))
                .cloned()
                .ok_or_else(|| {
                    let known: Vec<&str> = profiles
                        .iter()
                        .filter_map(|p| p.get("profile").and_then(Value::as_str))
                        .collect();
                    Error::admin(format!("no profile '{name}' (known: {})", known.join(", ")))
                })?
        }
        (Value::Object(_), None) => {
            return Err(Error::admin("catalog file given: pick one with --profile"))
        }
        _ => return Err(Error::admin("grants must be an array or a catalog object")),
    };
    Ok(serde_json::from_value(list)?)
}

/// Parse `dimension=value` pairs.
pub fn parse_scope_pairs(pairs: &[String]) -> Result<Vec<(String, String)>> {
    pairs
        .iter()
        .map(|p| {
            let (k, v) = p
                .split_once('=')
                .ok_or_else(|| Error::admin(format!("--scope '{p}': expected dimension=value")))?;
            let (k, v) = (k.trim(), v.trim());
            if k.is_empty() || v.is_empty() {
                return Err(Error::admin(format!(
                    "--scope '{p}': empty dimension or value"
                )));
            }
            Ok((k.to_string(), v.to_string()))
        })
        .collect()
}

/// Fill each open (`""`) dimension named in [pairs] with its value.
pub fn narrow_grants(grants: Vec<Capability>, pairs: &[(String, String)]) -> Vec<Capability> {
    grants
        .into_iter()
        .map(|mut cap| {
            if let Value::Object(scope) = &mut cap.scope {
                for (dim, value) in pairs {
                    if scope.get(dim).and_then(Value::as_str) == Some("") {
                        scope.insert(dim.clone(), Value::String(value.clone()));
                    }
                }
            }
            cap
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalog() -> Value {
        json!({
            "serviceId": "os20",
            "profiles": [
                { "profile": "ci_service", "permissions": [
                    { "action": "read", "scope": { "org": "", "resource": "" }, "delegable": false },
                    { "action": "package.sign", "scope": {}, "delegable": false, "effect": "deny" }
                ]}
            ]
        })
    }

    #[test]
    fn picks_a_profile_and_narrows_open_dimensions() {
        let grants = grants_from_value(&catalog(), Some("ci_service")).unwrap();
        let pairs = parse_scope_pairs(&["org=@acme".into()]).unwrap();
        let narrowed = narrow_grants(grants, &pairs);
        assert_eq!(narrowed[0].scope, json!({ "org": "@acme", "resource": "" }));
        assert_eq!(narrowed[1].scope, json!({}));
        assert_eq!(narrowed[1].effect.as_deref(), Some("deny"));
    }

    #[test]
    fn accepts_a_plain_capability_array() {
        let doc = json!([{ "action": "read", "scope": {}, "delegable": true }]);
        assert_eq!(grants_from_value(&doc, None).unwrap().len(), 1);
    }

    #[test]
    fn names_known_profiles_on_a_typo() {
        let err = grants_from_value(&catalog(), Some("ci")).unwrap_err();
        assert!(err.to_string().contains("ci_service"), "{err}");
    }

    #[test]
    fn rejects_bad_scope_pairs() {
        assert!(parse_scope_pairs(&["org".into()]).is_err());
        assert!(parse_scope_pairs(&["=x".into()]).is_err());
    }
}

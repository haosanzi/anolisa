//! Explain a single right against the installed projection, without opening the resource.

#[cfg(test)]
mod tests;

use std::fmt;

use asc_os_permission_types::path_contains;
use serde::Serialize;

use crate::{LandlockError, Report, invalid, report::RIGHTS};

/// Policy context for a single filesystem operation. Only a correlated kernel
/// event establishes the origin of a runtime denial.
#[derive(Debug, Serialize)]
pub struct Explanation {
    /// Component whose policy was evaluated.
    pub source: &'static str,
    /// Origin of this observation.
    pub evidence: &'static str,
    /// Cedar action family.
    pub action: &'static str,
    /// Canonical path, or parent directory for entry operations.
    pub resource: String,
    /// Landlock filesystem right.
    pub access: &'static str,
    /// Plain-language description of the right.
    pub operation: &'static str,
    /// Effect of the installed projection at this path.
    pub reason: &'static str,
    /// Matching Cedar restrictions, empty for default denial.
    pub statement_ids: Vec<String>,
    /// Human-readable policy basis.
    pub message: &'static str,
    /// Next step that preserves the policy.
    pub suggestion: &'static str,
}

impl fmt::Display for Explanation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[Landlock {}] {} ({}), path {:?}. {}",
            self.evidence, self.operation, self.access, self.resource, self.message
        )?;
        if !self.statement_ids.is_empty() {
            write!(f, " Cedar statements {:?}.", self.statement_ids)?;
        }
        write!(f, " {}", self.suggestion)
    }
}

impl Report {
    /// Compare an observed right and path with this launch's effective grants.
    /// No command is re-executed and no path is resolved after installation.
    ///
    /// # Errors
    /// Rejects unknown rights, non-canonical paths and incomplete installations.
    pub fn explain(&self, access: &str, path: &str) -> Result<Explanation, LandlockError> {
        // A real filename can contain wildcard characters. Only reject path
        // forms whose component boundaries would make the comparison ambiguous.
        if !path.starts_with('/')
            || path.contains('\0')
            || path.contains("//")
            || (path != "/" && path.ends_with('/'))
            || path
                .split('/')
                .any(|component| matches!(component, "." | ".."))
        {
            return Err(invalid(format!(
                "expected a canonical absolute path: {path:?}"
            )));
        }
        let &(right, access, operation) = RIGHTS
            .iter()
            .find(|(_, name, _)| *name == access)
            .ok_or_else(|| invalid(format!("unknown Landlock filesystem access {access:?}")))?;
        if self.installation != crate::Installation::Installed {
            return Err(invalid("no installed Landlock ruleset to explain"));
        }
        let action = match access {
            "execute" => "file.exec",
            "read_file" | "read_dir" => "file.read",
            _ => "file.write",
        };
        let mut result = Explanation {
            source: "landlock",
            evidence: "projection",
            action,
            resource: path.to_owned(),
            access,
            operation,
            reason: "default_deny",
            statement_ids: Vec::new(),
            message: "No projected grant covers this access. Landlock denies it by default.",
            suggestion: match action {
                "file.exec" => "Check file.exec grants for the program and its interpreter.",
                "file.read" => "Choose an authorized input or request read access.",
                _ => "Choose an authorized output or request the required write access.",
            },
        };
        if !self.handled_access.contains(&access) {
            if access == "refer" && self.kernel_abi == Some(1) {
                result.reason = "abi_limit";
                result.message = "Landlock ABI 1 always denies cross-directory reparenting.";
                result.suggestion = "Keep both entries in the same directory.";
            } else {
                result.reason = "unhandled";
                result.message = "This Landlock layer does not handle this access.";
                result.suggestion = "Check other security layers and filesystem permissions.";
            }
        } else if self.projected.iter().any(|grant| {
            grant.access.contains(&access)
                && (grant.path == path || (grant.recursive && path_contains(&grant.path, path)))
        }) {
            result.reason = "granted";
            result.message = "A projected grant covers this path and access.";
            result.suggestion =
                "Check the resolved object, other required rights and filesystem permissions.";
        } else {
            let matching = |withheld| {
                self.restrictions
                    .iter()
                    .filter(move |rule| rule.withheld == withheld && rule.applies(path, right))
                    .map(|rule| rule.id.clone())
                    .collect::<std::collections::BTreeSet<_>>()
            };
            let explicit = matching(false);
            if explicit.is_empty() {
                result.statement_ids = matching(true).into_iter().collect();
                if !result.statement_ids.is_empty() {
                    result.reason = "withheld";
                    result.message =
                        "The projection withheld a grant to preserve a Cedar restriction.";
                    result.suggestion =
                        "Review the projection diagnostics for the listed statements.";
                }
            } else {
                result.statement_ids = explicit.into_iter().collect();
                result.reason = "explicit_forbid";
                result.message = "A Cedar forbid excludes this access.";
                result.suggestion = "Review the matching statements before retrying.";
            }
        }
        Ok(result)
    }
}

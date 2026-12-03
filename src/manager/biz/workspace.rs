//! Workspace modules and user preferences (ADR-0002, ADR-0005, plan 2026-12-01 M1).

use chrono::Utc;
use tonic::Status;

use crate::manager::repository::UserPreferencesRow;
use crate::pb::service::identity::{OrgModule, UserPreferences};
use crate::pb::shared::organization::OrgRole;

use super::IdentityBiz;

/// Module keys in display order, with their default state.
pub const MODULES: [(&str, bool); 6] = [
    ("finance", true),
    ("planner", false),
    ("focus", false),
    ("notes", false),
    ("tools", false),
    ("review", false),
];

/// "finance" is the product's core and cannot be turned off.
pub const ALWAYS_ON: &str = "finance";

/// Theme ids (ADR-0006). The six ADR-0005 ids stay valid so a web client built
/// without the UI refresh still reads its own theme back; the web maps them to
/// the new ids when the refresh is on.
pub const THEMES: [&str; 19] = [
    // ADR-0005
    "light",
    "dark",
    "neon-lime",
    "cotton-candy",
    "ocean",
    "sunset",
    // ADR-0006
    "almanac",
    "private-bank",
    "ledger-blue",
    "celadon",
    "deep-night",
    "candy",
    "neon",
    "notebook",
    "tropical",
    "paper",
    "zen",
    "tet",
    "high-contrast",
];
pub const COLOR_MODES: [&str; 3] = ["system", "light", "dark"];
pub const FONT_SCALES: [&str; 3] = ["sm", "md", "lg"];

pub fn is_known_module(key: &str) -> bool {
    MODULES.iter().any(|(k, _)| *k == key)
}

pub fn default_preferences() -> UserPreferences {
    UserPreferences {
        theme: "light".into(),
        color_mode: "system".into(),
        module_colors: true,
        font_scale: "md".into(),
        hidden_modules: vec![],
        updated_at: 0,
    }
}

/// Validates and normalises a preferences update (unknown hidden modules and
/// duplicates are dropped; "finance" cannot be hidden).
pub fn normalize_preferences(mut p: UserPreferences) -> Result<UserPreferences, Status> {
    if !THEMES.contains(&p.theme.as_str()) {
        return Err(Status::invalid_argument(format!(
            "unknown theme: {}",
            p.theme
        )));
    }
    if !COLOR_MODES.contains(&p.color_mode.as_str()) {
        return Err(Status::invalid_argument(format!(
            "unknown color_mode: {}",
            p.color_mode
        )));
    }
    if !FONT_SCALES.contains(&p.font_scale.as_str()) {
        return Err(Status::invalid_argument(format!(
            "unknown font_scale: {}",
            p.font_scale
        )));
    }
    let mut hidden: Vec<String> = Vec::new();
    for k in p.hidden_modules.drain(..) {
        let k = k.trim().to_string();
        if is_known_module(&k) && k != ALWAYS_ON && !hidden.contains(&k) {
            hidden.push(k);
        }
    }
    p.hidden_modules = hidden;
    Ok(p)
}

/// Every known module with its stored or default state.
pub fn merge_modules(stored: &[crate::manager::repository::OrgModuleRow]) -> Vec<OrgModule> {
    MODULES
        .iter()
        .map(
            |(key, default)| match stored.iter().find(|r| r.module_key == *key) {
                Some(r) if *key != ALWAYS_ON => OrgModule {
                    module_key: key.to_string(),
                    enabled: r.enabled,
                    updated_by: r.updated_by.clone(),
                    updated_at: r.updated_at,
                },
                _ => OrgModule {
                    module_key: key.to_string(),
                    enabled: *default,
                    updated_by: String::new(),
                    updated_at: 0,
                },
            },
        )
        .collect()
}

impl IdentityBiz {
    async fn active_org_role(&self, org_id: &str, user_id: &str) -> Result<OrgRole, Status> {
        if org_id.trim().is_empty() {
            return Err(Status::invalid_argument("org_id is required"));
        }
        self.repo
            .find_org_member_role(org_id, user_id)
            .await
            .map_err(Self::map_internal_error)?
            .ok_or_else(|| Status::permission_denied("Caller is not an active org member"))
    }

    pub async fn list_org_modules(
        &self,
        caller_user_id: &str,
        org_id: &str,
    ) -> Result<Vec<OrgModule>, Status> {
        self.active_org_role(org_id, caller_user_id).await?;
        let stored = self
            .repo
            .list_org_modules(org_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(merge_modules(&stored))
    }

    pub async fn set_org_module(
        &self,
        caller_user_id: &str,
        org_id: &str,
        module_key: &str,
        enabled: bool,
    ) -> Result<OrgModule, Status> {
        if !is_known_module(module_key) {
            return Err(Status::invalid_argument(format!(
                "unknown module: {module_key}"
            )));
        }
        if module_key == ALWAYS_ON {
            return Err(Status::failed_precondition("finance cannot be turned off"));
        }
        let role = self.active_org_role(org_id, caller_user_id).await?;
        if !matches!(role, OrgRole::OrOwner | OrgRole::OrAdmin) {
            return Err(Status::permission_denied(
                "Only owner or admin can change modules",
            ));
        }
        let now = Utc::now().timestamp();
        self.repo
            .upsert_org_module(org_id, module_key, enabled, caller_user_id, now)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(OrgModule {
            module_key: module_key.to_string(),
            enabled,
            updated_by: caller_user_id.to_string(),
            updated_at: now,
        })
    }

    /// Internal check used by module services; unknown modules are off.
    pub async fn is_module_enabled(&self, org_id: &str, module_key: &str) -> Result<bool, Status> {
        if !is_known_module(module_key) {
            return Ok(false);
        }
        let stored = self
            .repo
            .list_org_modules(org_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(merge_modules(&stored)
            .into_iter()
            .any(|m| m.module_key == module_key && m.enabled))
    }

    pub async fn get_user_preferences(&self, user_id: &str) -> Result<UserPreferences, Status> {
        let row = self
            .repo
            .get_user_preferences(user_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(match row {
            None => default_preferences(),
            Some(r) => UserPreferences {
                theme: r.theme,
                color_mode: r.color_mode,
                module_colors: r.module_colors,
                font_scale: r.font_scale,
                hidden_modules: r
                    .hidden_modules
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
                updated_at: r.updated_at,
            },
        })
    }

    pub async fn update_user_preferences(
        &self,
        user_id: &str,
        prefs: UserPreferences,
    ) -> Result<UserPreferences, Status> {
        let mut p = normalize_preferences(prefs)?;
        p.updated_at = Utc::now().timestamp();
        let row = UserPreferencesRow {
            theme: p.theme.clone(),
            color_mode: p.color_mode.clone(),
            module_colors: p.module_colors,
            font_scale: p.font_scale.clone(),
            hidden_modules: p.hidden_modules.join(","),
            updated_at: p.updated_at,
        };
        self.repo
            .upsert_user_preferences(user_id, &row)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::repository::OrgModuleRow;

    fn prefs(theme: &str, mode: &str, font: &str, hidden: &[&str]) -> UserPreferences {
        UserPreferences {
            theme: theme.into(),
            color_mode: mode.into(),
            module_colors: true,
            font_scale: font.into(),
            hidden_modules: hidden.iter().map(|s| s.to_string()).collect(),
            updated_at: 0,
        }
    }

    #[test]
    fn modules_default_to_finance_only() {
        let m = merge_modules(&[]);
        assert_eq!(m.len(), MODULES.len());
        assert!(m.iter().all(|x| x.enabled == (x.module_key == "finance")));
    }

    #[test]
    fn stored_rows_override_defaults_except_finance() {
        let rows = vec![
            OrgModuleRow {
                module_key: "planner".into(),
                enabled: true,
                updated_by: "u".into(),
                updated_at: 5,
            },
            OrgModuleRow {
                module_key: "finance".into(),
                enabled: false,
                updated_by: "u".into(),
                updated_at: 5,
            },
            OrgModuleRow {
                module_key: "legacy".into(),
                enabled: true,
                updated_by: "u".into(),
                updated_at: 5,
            },
        ];
        let m = merge_modules(&rows);
        let get = |k: &str| m.iter().find(|x| x.module_key == k).unwrap().clone();
        assert!(get("planner").enabled);
        assert!(
            get("finance").enabled,
            "finance cannot be switched off by a stray row"
        );
        assert!(!m.iter().any(|x| x.module_key == "legacy"));
    }

    #[test]
    fn preferences_are_validated_and_normalised() {
        let p = normalize_preferences(prefs(
            "ocean",
            "dark",
            "lg",
            &["planner", "finance", "planner", "nope"],
        ))
        .unwrap();
        assert_eq!(p.hidden_modules, vec!["planner".to_string()]);
        assert!(normalize_preferences(prefs("pink", "system", "md", &[])).is_err());
        // ADR-0006 ids are accepted and stored as sent, old ids too.
        for t in [
            "almanac",
            "deep-night",
            "high-contrast",
            "tet",
            "light",
            "sunset",
        ] {
            assert_eq!(
                normalize_preferences(prefs(t, "system", "md", &[]))
                    .unwrap()
                    .theme,
                t
            );
        }
        assert!(normalize_preferences(prefs("light", "auto", "md", &[])).is_err());
        assert!(normalize_preferences(prefs("light", "system", "xl", &[])).is_err());
    }
}

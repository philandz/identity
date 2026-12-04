//! Workspace modules and user preferences (ADR-0002, ADR-0005, plan 2026-12-01 M1).

use sqlx::Row;

use super::IdentityRepository;

/// One stored `org_modules` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgModuleRow {
    pub module_key: String,
    pub enabled: bool,
    pub updated_by: String,
    pub updated_at: i64,
}

/// One stored `user_preferences` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPreferencesRow {
    pub theme: String,
    pub color_mode: String,
    pub module_colors: bool,
    pub font_scale: String,
    /// Comma-separated module keys.
    pub hidden_modules: String,
    pub updated_at: i64,
}

impl IdentityRepository {
    pub async fn list_org_modules(&self, org_id: &str) -> Result<Vec<OrgModuleRow>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT module_key, enabled, updated_by, updated_at FROM org_modules WHERE org_id = ?",
        )
        .bind(org_id)
        .fetch_all(&*self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(OrgModuleRow {
                    module_key: r.try_get("module_key")?,
                    enabled: r.try_get("enabled")?,
                    updated_by: r.try_get("updated_by")?,
                    updated_at: r.try_get("updated_at")?,
                })
            })
            .collect()
    }

    pub async fn upsert_org_module(
        &self,
        org_id: &str,
        module_key: &str,
        enabled: bool,
        updated_by: &str,
        updated_at: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO org_modules (org_id, module_key, enabled, updated_by, updated_at)
             VALUES (?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), updated_by = VALUES(updated_by),
                                     updated_at = VALUES(updated_at)",
        )
        .bind(org_id)
        .bind(module_key)
        .bind(enabled)
        .bind(updated_by)
        .bind(updated_at)
        .execute(&*self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_user_preferences(
        &self,
        user_id: &str,
    ) -> Result<Option<UserPreferencesRow>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT theme, color_mode, module_colors, font_scale, hidden_modules, updated_at
             FROM user_preferences WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_optional(&*self.pool)
        .await?;
        row.map(|r| {
            Ok(UserPreferencesRow {
                theme: r.try_get("theme")?,
                color_mode: r.try_get("color_mode")?,
                module_colors: r.try_get("module_colors")?,
                font_scale: r.try_get("font_scale")?,
                hidden_modules: r.try_get("hidden_modules")?,
                updated_at: r.try_get("updated_at")?,
            })
        })
        .transpose()
    }

    pub async fn upsert_user_preferences(
        &self,
        user_id: &str,
        p: &UserPreferencesRow,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO user_preferences
                 (user_id, theme, color_mode, module_colors, font_scale, hidden_modules, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE theme = VALUES(theme), color_mode = VALUES(color_mode),
                 module_colors = VALUES(module_colors), font_scale = VALUES(font_scale),
                 hidden_modules = VALUES(hidden_modules), updated_at = VALUES(updated_at)",
        )
        .bind(user_id)
        .bind(&p.theme)
        .bind(&p.color_mode)
        .bind(p.module_colors)
        .bind(&p.font_scale)
        .bind(&p.hidden_modules)
        .bind(p.updated_at)
        .execute(&*self.pool)
        .await?;
        Ok(())
    }
}

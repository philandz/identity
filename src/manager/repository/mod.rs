mod workspace;
pub use workspace::{OrgModuleRow, UserPreferencesRow};

use crate::converters::{
    base_status_to_db, invitation_status_from_db, invitation_status_to_db, member_status_from_db,
    member_status_to_db, org_role_from_db, org_role_to_db, user_type_to_db, DbOrganization,
    DbPasswordResetToken, DbUser, DbUserOrganization,
};
use crate::pb::common::base::BaseStatus;
use crate::pb::shared::organization::{InvitationStatus, MemberStatus, OrgRole};
use crate::pb::shared::user::UserType;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sqlx::Row;

pub struct IdentityRepository {
    inner: philand_storage::repo::Repo,
    pool: std::sync::Arc<sqlx::Pool<sqlx::MySql>>,
}

impl Clone for IdentityRepository {
    fn clone(&self) -> Self {
        // Re-derive the inner `Repo` from the shared pool. The pool is the
        // only piece of real state — the inner wrapper is stateless.
        Self::from_pool(self.pool.clone())
    }
}

/// Parameters for paginated list queries.
#[derive(Debug, Default)]
pub struct ListQuery {
    pub search: Option<String>,
    pub status: Option<String>,
    pub user_type: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
    pub page: i32,
    pub page_size: i32,
}

/// Table holding the super-admin audit trail (migration 20261127100001).
pub const ADMIN_AUDIT_LOGS: &str = "philandz.admin_audit_logs";

/// Insert shape for one audit row.
pub struct NewAuditLog<'a> {
    pub actor_id: &'a str,
    pub actor_email: &'a str,
    pub action: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub status_code: i32,
    pub payload: &'a str,
    pub ip: &'a str,
    pub user_agent: &'a str,
    pub request_id: &'a str,
}

#[derive(Debug, Default)]
pub struct AuditLogQuery {
    pub actor_id: Option<String>,
    pub action: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub query: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub page: i32,
    pub page_size: i32,
}

#[derive(sqlx::FromRow, Debug)]
pub struct DbAuditLog {
    pub id: String,
    pub actor_id: String,
    pub actor_email: String,
    pub action: String,
    pub method: String,
    pub path: String,
    pub target_type: String,
    pub target_id: String,
    pub status_code: i16,
    pub payload: Option<String>,
    pub ip: String,
    pub user_agent: String,
    pub request_id: String,
    pub created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow, Debug)]
pub struct DbUserMembership {
    pub org_id: String,
    pub org_name: String,
    pub org_role: String,
    pub status: String,
    pub joined_at: DateTime<Utc>,
    pub org_status: String,
}

/// Cut a string to at most `max` bytes on a char boundary.
fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub struct OrgSummaryRow {
    pub id: String,
    pub name: String,
    pub role: OrgRole,
}

pub struct OrgMemberRow {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub avatar: Option<String>,
    pub role: OrgRole,
    pub status: MemberStatus,
    pub joined_at: i64,
}

pub struct OrganizationInvitationRow {
    pub id: String,
    pub org_id: String,
    pub inviter_id: String,
    pub invitee_email: String,
    pub org_role: OrgRole,
    pub status: InvitationStatus,
    pub expires_at: i64,
    pub created_at: i64,
}

/// A pending invitation addressed to the caller, with what the invitee needs to decide.
pub struct MyInvitationRow {
    pub id: String,
    pub org_id: String,
    pub org_name: String,
    pub inviter_name: String,
    pub org_role: OrgRole,
    pub expires_at: i64,
    pub created_at: i64,
}

/// One row of `platform_settings` (encrypted secret). The caller is
/// responsible for encryption/decryption — we just persist opaque bytes.
pub struct PlatformSettingRow {
    pub key: String,
    pub value_ciphertext: String,
    pub updated_by: Option<String>,
}

/// One row of `platform_settings_public` (non-secret JSON config).
pub struct PlatformSettingPublicRow {
    pub key: String,
    pub value_json: serde_json::Value,
    pub updated_by: Option<String>,
}

/// One row of `password_change_otps`.
pub struct PasswordChangeOtpRow {
    pub id: String,
    pub user_id: String,
    pub otp_hash: String,
    pub expires_at: DateTime<Utc>,
    pub attempts: u8,
    pub max_attempts: u8,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub struct UpsertOrganizationInvitationParams<'a> {
    pub id: &'a str,
    pub org_id: &'a str,
    pub inviter_id: &'a str,
    pub invitee_email: &'a str,
    pub org_role: OrgRole,
    pub token_hash: &'a str,
    pub status: InvitationStatus,
    pub expires_at: DateTime<Utc>,
}

impl IdentityRepository {
    pub async fn new(
        config: &philand_configs::IdentityServiceConfig,
    ) -> Result<Self, philand_storage::StorageError> {
        let pool = std::sync::Arc::new(
            sqlx::mysql::MySqlPoolOptions::new()
                .connect(&config.database_url)
                .await
                .map_err(philand_storage::StorageError::Sqlx)?,
        );
        let repo = Self::from_pool(pool);
        repo.ensure_tables().await?;
        Ok(repo)
    }

    pub fn from_pool(pool: std::sync::Arc<sqlx::Pool<sqlx::MySql>>) -> Self {
        Self {
            inner: philand_storage::repo::Repo::from_pool(pool.clone(), None),
            pool,
        }
    }

    async fn ensure_tables(&self) -> Result<(), philand_storage::StorageError> {
        let mut migrator = sqlx::migrate::Migrator::new(std::path::Path::new("./migrations"))
            .await
            .map_err(|e| philand_storage::StorageError::Sqlx(e.into()))?;
        migrator.set_ignore_missing(true);
        migrator
            .run(&*self.pool)
            .await
            .map_err(|e| philand_storage::StorageError::Sqlx(e.into()))
    }

    pub async fn insert_user(
        &self,
        id: &str,
        email: &str,
        password_hash: &str,
        display_name: &str,
        user_type: UserType,
        status: BaseStatus,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert("id".to_string(), Value::String(id.to_string()));
        data.insert("email".to_string(), Value::String(email.to_string()));
        data.insert(
            "password_hash".to_string(),
            Value::String(password_hash.to_string()),
        );
        data.insert(
            "display_name".to_string(),
            Value::String(display_name.to_string()),
        );
        data.insert(
            "user_type".to_string(),
            Value::String(user_type_to_db(user_type).to_string()),
        );
        data.insert(
            "status".to_string(),
            Value::String(base_status_to_db(status).to_string()),
        );

        self.inner
            .create(philand_table::table::USERS, &data)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_user_with_default_organization(
        &self,
        user_id: &str,
        email: &str,
        password_hash: &str,
        display_name: &str,
        user_type: UserType,
        user_status: BaseStatus,
        org_id: &str,
        org_name: &str,
        org_role: OrgRole,
        membership_status: MemberStatus,
    ) -> Result<DbUser, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        let organization_members = table_name(philand_table::table::ORGANIZATION_MEMBERS);

        let mut tx = self.pool.begin().await?;

        sqlx::query(&format!(
            "INSERT INTO {users} (id, email, password_hash, display_name, user_type, status) VALUES (?, ?, ?, ?, ?, ?)"
        ))
        .bind(user_id)
        .bind(email)
        .bind(password_hash)
        .bind(display_name)
        .bind(user_type_to_db(user_type))
        .bind(base_status_to_db(user_status))
        .execute(&mut *tx)
        .await?;

        sqlx::query(&format!(
            "INSERT INTO {organizations} (id, name, owner_user_id, status) VALUES (?, ?, ?, ?)"
        ))
        .bind(org_id)
        .bind(org_name)
        .bind(user_id)
        .bind(base_status_to_db(BaseStatus::BsActive))
        .execute(&mut *tx)
        .await?;

        sqlx::query(&format!(
            "INSERT INTO {organization_members} (org_id, user_id, org_role, status) VALUES (?, ?, ?, ?)"
        ))
        .bind(org_id)
        .bind(user_id)
        .bind(org_role_to_db(org_role))
        .bind(member_status_to_db(membership_status))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.find_user_by_id(user_id)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }

    pub fn is_unique_violation(&self, error: &sqlx::Error) -> bool {
        error.as_database_error().is_some_and(|db_error| {
            let code_match = db_error
                .code()
                .is_some_and(|code| code == "1062" || code == "23000");
            let message_match = db_error
                .message()
                .to_ascii_lowercase()
                .contains("duplicate entry");
            code_match || message_match
        })
    }

    pub async fn find_user_by_id(&self, id: &str) -> Result<Option<DbUser>, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(id.to_string()));
        let row = self
            .inner
            .get(philand_table::table::USERS, &filters)
            .await
            .map_err(map_storage_error)?;
        Ok(row.map(map_to_db_user))
    }

    pub async fn find_user_by_email(&self, email: &str) -> Result<Option<DbUser>, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("email".to_string(), Value::String(email.to_string()));
        let row = self
            .inner
            .get(philand_table::table::USERS, &filters)
            .await
            .map_err(map_storage_error)?;
        Ok(row.map(map_to_db_user))
    }

    pub async fn list_users(&self) -> Result<Vec<DbUser>, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        sqlx::query_as::<_, DbUser>(&format!("SELECT * FROM {users} ORDER BY created_at DESC"))
            .fetch_all(&*self.pool)
            .await
    }

    /// Paginated, filtered, sorted user list. Returns (rows, total_count).
    pub async fn list_users_paged(&self, q: &ListQuery) -> Result<(Vec<DbUser>, i64), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);

        // Build WHERE clauses
        let mut conditions: Vec<String> = Vec::new();
        let mut binds: Vec<String> = Vec::new();

        if let Some(ref search) = q.search {
            conditions.push("(display_name LIKE ? OR email LIKE ?)".to_string());
            let pattern = format!("%{search}%");
            binds.push(pattern.clone());
            binds.push(pattern);
        }
        if let Some(ref status) = q.status {
            conditions.push("status = ?".to_string());
            binds.push(status.clone());
        }
        if let Some(ref user_type) = q.user_type {
            conditions.push("user_type = ?".to_string());
            binds.push(user_type.clone());
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let sort_col = match q.sort_by.as_deref() {
            Some("email") => "email",
            Some("display_name") => "display_name",
            Some("user_type") => "user_type",
            Some("status") => "status",
            Some("last_login_at") => "last_login_at",
            Some("last_seen_at") => "last_seen_at",
            _ => "created_at",
        };
        let sort_dir = if q.sort_dir.as_deref() == Some("desc") {
            "DESC"
        } else {
            "ASC"
        };
        let limit = q.page_size.clamp(1, 100) as i64;
        let offset = ((q.page.max(1) - 1) as i64) * limit;

        // Count query
        let count_sql = format!("SELECT COUNT(*) as count FROM {users} {where_clause}");
        let mut count_q = sqlx::query(&count_sql);
        for b in &binds {
            count_q = count_q.bind(b);
        }
        let total: i64 = count_q.fetch_one(&*self.pool).await?.try_get("count")?;

        // Data query
        let data_sql = format!(
            "SELECT * FROM {users} {where_clause} ORDER BY {sort_col} {sort_dir} LIMIT ? OFFSET ?"
        );
        let mut data_q = sqlx::query_as::<_, DbUser>(&data_sql);
        for b in &binds {
            data_q = data_q.bind(b);
        }
        data_q = data_q.bind(limit).bind(offset);
        let rows = data_q.fetch_all(&*self.pool).await?;

        Ok((rows, total))
    }

    pub async fn count_active_super_admin_users(&self) -> Result<i64, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let row = sqlx::query(&format!(
            "SELECT COUNT(*) as count FROM {users} WHERE user_type = ? AND status = ?"
        ))
        .bind(user_type_to_db(UserType::UtSuperAdmin))
        .bind(base_status_to_db(BaseStatus::BsActive))
        .fetch_one(&*self.pool)
        .await?;

        row.try_get("count")
    }

    /// How many organizations name this user as their owner (they block deleting the user).
    pub async fn count_organizations_owned_by(&self, user_id: &str) -> Result<i64, sqlx::Error> {
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        let row = sqlx::query(&format!(
            "SELECT COUNT(*) as count FROM {organizations} WHERE owner_user_id = ?"
        ))
        .bind(user_id)
        .fetch_one(&*self.pool)
        .await?;

        row.try_get("count")
    }

    // -----------------------------------------------------------------------
    // Sign-in activity
    // -----------------------------------------------------------------------

    /// Successful sign-in: bump the counter, stamp last login/seen, reset failures.
    pub async fn record_login_success(&self, user_id: &str) -> Result<(), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        sqlx::query(&format!(
            "UPDATE {users} SET last_login_at = CURRENT_TIMESTAMP, \
                 last_seen_at = CURRENT_TIMESTAMP, login_count = login_count + 1, \
                 failed_login_count = 0, updated_at = updated_at \
             WHERE id = ?"
        ))
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        Ok(())
    }

    /// Wrong password for an existing account.
    pub async fn record_login_failure(&self, user_id: &str) -> Result<(), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        sqlx::query(&format!(
            "UPDATE {users} SET failed_login_count = failed_login_count + 1, \
                 updated_at = updated_at WHERE id = ?"
        ))
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        Ok(())
    }

    /// Mark the user as seen. Throttled in SQL to one write per 5 minutes.
    pub async fn touch_last_seen(&self, user_id: &str) -> Result<(), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        sqlx::query(&format!(
            "UPDATE {users} SET last_seen_at = CURRENT_TIMESTAMP, updated_at = updated_at \
             WHERE id = ? AND (last_seen_at IS NULL \
                 OR last_seen_at < CURRENT_TIMESTAMP - INTERVAL 5 MINUTE)"
        ))
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        Ok(())
    }

    /// Organizations a user belongs to, any membership status (admin view).
    pub async fn list_user_memberships(
        &self,
        user_id: &str,
    ) -> Result<Vec<DbUserMembership>, sqlx::Error> {
        let org_members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        sqlx::query_as::<_, DbUserMembership>(&format!(
            "SELECT o.id AS org_id, o.name AS org_name, om.org_role, om.status, \
                    om.joined_at, o.status AS org_status \
             FROM {org_members} om \
             INNER JOIN {organizations} o ON o.id = BINARY om.org_id \
             WHERE BINARY om.user_id = BINARY ? \
             ORDER BY om.joined_at ASC"
        ))
        .bind(user_id)
        .fetch_all(&*self.pool)
        .await
    }

    // -----------------------------------------------------------------------
    // Super-admin support actions
    // -----------------------------------------------------------------------

    /// End every session issued until now (tokens with an earlier `iat` are refused).
    /// One second ahead so a token minted in the current second is also cut.
    pub async fn cut_tokens_now(&self, user_id: &str) -> Result<u64, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let res = sqlx::query(&format!(
            "UPDATE {users} SET tokens_valid_after = CURRENT_TIMESTAMP + INTERVAL 1 SECOND, \
                 updated_at = updated_at WHERE id = ?"
        ))
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn update_user_email(&self, user_id: &str, email: &str) -> Result<u64, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let res = sqlx::query(&format!("UPDATE {users} SET email = ? WHERE id = ?"))
            .bind(email)
            .bind(user_id)
            .execute(&*self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn unlink_google(&self, user_id: &str) -> Result<(), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        sqlx::query(&format!(
            "UPDATE {users} SET google_id = NULL, google_email = NULL, google_avatar = NULL WHERE id = ?"
        ))
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        sqlx::query("DELETE FROM user_oauth_providers WHERE user_id = ? AND provider = 'google'")
            .bind(user_id)
            .execute(&*self.pool)
            .await?;
        Ok(())
    }

    /// Membership row in any status: (role, status).
    pub async fn find_org_membership_any(
        &self,
        org_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, String)>, sqlx::Error> {
        let members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let row = sqlx::query(&format!(
            "SELECT org_role, status FROM {members} WHERE org_id = ? AND user_id = ? LIMIT 1"
        ))
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&*self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some((r.try_get("org_role")?, r.try_get("status")?))),
            None => Ok(None),
        }
    }

    /// Set role and status on an existing membership row (reactivates a disabled one).
    pub async fn set_org_membership(
        &self,
        org_id: &str,
        user_id: &str,
        role: OrgRole,
        status: MemberStatus,
    ) -> Result<u64, sqlx::Error> {
        let members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let res = sqlx::query(&format!(
            "UPDATE {members} SET org_role = ?, status = ? WHERE org_id = ? AND user_id = ?"
        ))
        .bind(org_role_to_db(role))
        .bind(member_status_to_db(status))
        .bind(org_id)
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// (active members, pending unexpired invitations) for an organization.
    pub async fn organization_counts(&self, org_id: &str) -> Result<(i64, i64), sqlx::Error> {
        let members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let active: i64 = sqlx::query(&format!(
            "SELECT COUNT(*) AS count FROM {members} WHERE org_id = ? AND status = ?"
        ))
        .bind(org_id)
        .bind(member_status_to_db(MemberStatus::MsActive))
        .fetch_one(&*self.pool)
        .await?
        .try_get("count")?;
        let pending: i64 = sqlx::query(&format!(
            "SELECT COUNT(*) AS count FROM {invitations} \
             WHERE org_id = ? AND status = ? AND expires_at > NOW()"
        ))
        .bind(org_id)
        .bind(invitation_status_to_db(InvitationStatus::IsPending))
        .fetch_one(&*self.pool)
        .await?
        .try_get("count")?;
        Ok((active, pending))
    }

    // -----------------------------------------------------------------------
    // Admin audit trail
    // -----------------------------------------------------------------------

    pub async fn insert_audit_log(&self, log: &NewAuditLog<'_>) -> Result<String, sqlx::Error> {
        let table = table_name(ADMIN_AUDIT_LOGS);
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(&format!(
            "INSERT INTO {table} (id, actor_id, actor_email, action, method, path, \
                 target_type, target_id, status_code, payload, ip, user_agent, request_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .bind(&id)
        .bind(log.actor_id)
        .bind(truncate(log.actor_email, 255))
        .bind(truncate(log.action, 64))
        .bind(truncate(log.method, 10))
        .bind(truncate(log.path, 512))
        .bind(truncate(log.target_type, 32))
        .bind(truncate(log.target_id, 64))
        .bind(log.status_code)
        .bind(if log.payload.is_empty() {
            None
        } else {
            Some(truncate(log.payload, 65_000))
        })
        .bind(truncate(log.ip, 64))
        .bind(truncate(log.user_agent, 512))
        .bind(truncate(log.request_id, 64))
        .execute(&*self.pool)
        .await?;
        Ok(id)
    }

    /// Filtered, newest-first page of audit rows. Returns (rows, total_count).
    pub async fn list_audit_logs(
        &self,
        q: &AuditLogQuery,
    ) -> Result<(Vec<DbAuditLog>, i64), sqlx::Error> {
        let table = table_name(ADMIN_AUDIT_LOGS);
        let mut conditions: Vec<&str> = Vec::new();
        let mut binds: Vec<String> = Vec::new();
        if let Some(v) = &q.actor_id {
            conditions.push("actor_id = ?");
            binds.push(v.clone());
        }
        if let Some(v) = &q.action {
            // "user" matches every user.* action; "user.update" matches exactly.
            if v.contains('.') {
                conditions.push("action = ?");
                binds.push(v.clone());
            } else {
                conditions.push("action LIKE ?");
                binds.push(format!("{v}.%"));
            }
        }
        if let Some(v) = &q.target_type {
            conditions.push("target_type = ?");
            binds.push(v.clone());
        }
        if let Some(v) = &q.target_id {
            conditions.push("target_id = ?");
            binds.push(v.clone());
        }
        if let Some(v) = &q.query {
            // Admin volume is small (hundreds of rows a day at most), so a scan of the
            // payload is affordable and lets "the email I created" be found.
            conditions.push(
                "(action LIKE ? OR path LIKE ? OR target_id LIKE ? OR actor_email LIKE ? OR payload LIKE ?)",
            );
            let pattern = format!("%{v}%");
            for _ in 0..5 {
                binds.push(pattern.clone());
            }
        }
        let mut ts_binds: Vec<DateTime<Utc>> = Vec::new();
        if let Some(from) = q.from {
            conditions.push("created_at >= ?");
            ts_binds.push(from);
        }
        if let Some(to) = q.to {
            conditions.push("created_at <= ?");
            ts_binds.push(to);
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let limit = q.page_size.clamp(1, 100) as i64;
        let offset = ((q.page.max(1) - 1) as i64) * limit;

        let count_sql = format!("SELECT COUNT(*) AS count FROM {table} {where_clause}");
        let mut count_q = sqlx::query(&count_sql);
        for b in &binds {
            count_q = count_q.bind(b);
        }
        for t in &ts_binds {
            count_q = count_q.bind(t);
        }
        let total: i64 = count_q.fetch_one(&*self.pool).await?.try_get("count")?;

        let data_sql = format!(
            "SELECT * FROM {table} {where_clause} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        );
        let mut data_q = sqlx::query_as::<_, DbAuditLog>(&data_sql);
        for b in &binds {
            data_q = data_q.bind(b);
        }
        for t in &ts_binds {
            data_q = data_q.bind(t);
        }
        let rows = data_q
            .bind(limit)
            .bind(offset)
            .fetch_all(&*self.pool)
            .await?;
        Ok((rows, total))
    }

    /// Delete audit rows older than `days`. Returns the number removed.
    pub async fn purge_audit_logs_older_than(&self, days: i64) -> Result<u64, sqlx::Error> {
        let table = table_name(ADMIN_AUDIT_LOGS);
        let res = sqlx::query(&format!(
            "DELETE FROM {table} WHERE created_at < CURRENT_TIMESTAMP - INTERVAL ? DAY LIMIT 10000"
        ))
        .bind(days)
        .execute(&*self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn update_user_admin(
        &self,
        user_id: &str,
        display_name: Option<&str>,
        user_type: Option<UserType>,
        status: Option<BaseStatus>,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();

        if let Some(v) = display_name {
            data.insert(
                "display_name".to_string(),
                Value::String(v.trim().to_string()),
            );
        }

        if let Some(v) = user_type {
            data.insert(
                "user_type".to_string(),
                Value::String(user_type_to_db(v).to_string()),
            );
        }

        if let Some(v) = status {
            data.insert(
                "status".to_string(),
                Value::String(base_status_to_db(v).to_string()),
            );
        }

        if data.is_empty() {
            return Ok(());
        }

        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(user_id.to_string()));
        self.inner
            .update(philand_table::table::USERS, &data, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn insert_organization(
        &self,
        id: &str,
        name: &str,
        owner_user_id: &str,
        status: BaseStatus,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert("id".to_string(), Value::String(id.to_string()));
        data.insert("name".to_string(), Value::String(name.to_string()));
        data.insert(
            "owner_user_id".to_string(),
            Value::String(owner_user_id.to_string()),
        );
        data.insert(
            "status".to_string(),
            Value::String(base_status_to_db(status).to_string()),
        );
        self.inner
            .create(philand_table::table::ORGANIZATIONS, &data)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn insert_organization_member(
        &self,
        org_id: &str,
        user_id: &str,
        org_role: OrgRole,
        status: MemberStatus,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert("org_id".to_string(), Value::String(org_id.to_string()));
        data.insert("user_id".to_string(), Value::String(user_id.to_string()));
        data.insert(
            "org_role".to_string(),
            Value::String(org_role_to_db(org_role).to_string()),
        );
        data.insert(
            "status".to_string(),
            Value::String(member_status_to_db(status).to_string()),
        );
        self.inner
            .create(philand_table::table::ORGANIZATION_MEMBERS, &data)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn find_user_org_summaries(
        &self,
        user_id: &str,
    ) -> Result<Vec<OrgSummaryRow>, sqlx::Error> {
        let org_members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        let active_status = member_status_to_db(MemberStatus::MsActive);

        let rows = sqlx::query(&format!(
            "SELECT om.org_id, om.org_role, o.name \
             FROM {org_members} om \
             INNER JOIN {organizations} o ON om.org_id = BINARY o.id \
             WHERE BINARY om.user_id = BINARY ? AND om.status = ?"
        ))
        .bind(user_id)
        .bind(active_status)
        .fetch_all(&*self.pool)
        .await?;

        let out = rows
            .into_iter()
            .map(|row| -> Result<OrgSummaryRow, sqlx::Error> {
                Ok(OrgSummaryRow {
                    id: row.try_get("org_id")?,
                    name: row.try_get("name")?,
                    role: org_role_from_db(&row.try_get::<String, _>("org_role")?),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(out)
    }

    pub async fn find_user_organizations(
        &self,
        user_id: &str,
    ) -> Result<Vec<DbUserOrganization>, sqlx::Error> {
        let org_members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        let active_status = member_status_to_db(MemberStatus::MsActive);

        sqlx::query_as::<_, DbUserOrganization>(&format!(
            "SELECT o.id, o.name, om.org_role, o.owner_user_id, o.status, \
                    o.created_at, o.updated_at, o.deleted_at, o.created_by, o.updated_by \
             FROM {organizations} o \
             INNER JOIN {org_members} om ON o.id = BINARY om.org_id \
             WHERE BINARY om.user_id = BINARY ? AND om.status = ?"
        ))
        .bind(user_id)
        .bind(active_status)
        .fetch_all(&*self.pool)
        .await
    }

    pub async fn list_organizations(&self) -> Result<Vec<DbOrganization>, sqlx::Error> {
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        sqlx::query_as::<_, DbOrganization>(&format!(
            "SELECT * FROM {organizations} ORDER BY created_at DESC"
        ))
        .fetch_all(&*self.pool)
        .await
    }

    /// Paginated, filtered, sorted organization list. Returns (rows, total_count).
    pub async fn list_organizations_paged(
        &self,
        q: &ListQuery,
    ) -> Result<(Vec<DbOrganization>, i64), sqlx::Error> {
        let organizations = table_name(philand_table::table::ORGANIZATIONS);

        let mut conditions: Vec<String> = Vec::new();
        let mut binds: Vec<String> = Vec::new();

        if let Some(ref search) = q.search {
            conditions.push("name LIKE ?".to_string());
            binds.push(format!("%{search}%"));
        }
        if let Some(ref status) = q.status {
            conditions.push("status = ?".to_string());
            binds.push(status.clone());
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let sort_col = match q.sort_by.as_deref() {
            Some("name") => "name",
            Some("status") => "status",
            _ => "created_at",
        };
        let sort_dir = if q.sort_dir.as_deref() == Some("desc") {
            "DESC"
        } else {
            "ASC"
        };
        let limit = q.page_size.clamp(1, 100) as i64;
        let offset = ((q.page.max(1) - 1) as i64) * limit;

        let count_sql = format!("SELECT COUNT(*) as count FROM {organizations} {where_clause}");
        let mut count_q = sqlx::query(&count_sql);
        for b in &binds {
            count_q = count_q.bind(b);
        }
        let total: i64 = count_q.fetch_one(&*self.pool).await?.try_get("count")?;

        let data_sql = format!(
            "SELECT * FROM {organizations} {where_clause} ORDER BY {sort_col} {sort_dir} LIMIT ? OFFSET ?"
        );
        let mut data_q = sqlx::query_as::<_, DbOrganization>(&data_sql);
        for b in &binds {
            data_q = data_q.bind(b);
        }
        data_q = data_q.bind(limit).bind(offset);
        let rows = data_q.fetch_all(&*self.pool).await?;

        Ok((rows, total))
    }

    pub async fn find_organization_by_id(
        &self,
        org_id: &str,
    ) -> Result<Option<DbOrganization>, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(org_id.to_string()));
        let row = self
            .inner
            .get(philand_table::table::ORGANIZATIONS, &filters)
            .await
            .map_err(map_storage_error)?;
        Ok(row.map(map_to_db_organization))
    }

    pub async fn update_organization_admin(
        &self,
        org_id: &str,
        name: Option<&str>,
        status: Option<BaseStatus>,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();

        if let Some(v) = name {
            data.insert("name".to_string(), Value::String(v.trim().to_string()));
        }

        if let Some(v) = status {
            data.insert(
                "status".to_string(),
                Value::String(base_status_to_db(v).to_string()),
            );
        }

        if data.is_empty() {
            return Ok(());
        }

        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(org_id.to_string()));
        self.inner
            .update(philand_table::table::ORGANIZATIONS, &data, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn insert_revoked_token(
        &self,
        token_hash: &str,
        user_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert(
            "token_hash".to_string(),
            Value::String(token_hash.to_string()),
        );
        data.insert("user_id".to_string(), Value::String(user_id.to_string()));
        data.insert(
            "expires_at".to_string(),
            Value::String(fmt_db_time(expires_at)),
        );
        let res = self
            .inner
            .create(philand_table::table::REVOKED_TOKENS, &data)
            .await
            .map(|_| ())
            .map_err(map_storage_error);

        match res {
            Ok(()) => Ok(()),
            // Token is already revoked — idempotent, treat as success.
            Err(e) if self.is_unique_violation(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn is_token_revoked(&self, token_hash: &str) -> Result<bool, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert(
            "token_hash".to_string(),
            Value::String(token_hash.to_string()),
        );
        Ok(self
            .inner
            .get(philand_table::table::REVOKED_TOKENS, &filters)
            .await
            .map_err(map_storage_error)?
            .is_some())
    }

    pub async fn insert_password_reset_token(
        &self,
        id: &str,
        user_id: &str,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert("id".to_string(), Value::String(id.to_string()));
        data.insert("user_id".to_string(), Value::String(user_id.to_string()));
        data.insert(
            "token_hash".to_string(),
            Value::String(token_hash.to_string()),
        );
        data.insert(
            "expires_at".to_string(),
            Value::String(fmt_db_time(expires_at)),
        );
        self.inner
            .create(philand_table::table::PASSWORD_RESET_TOKENS, &data)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn find_valid_password_reset_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<DbPasswordResetToken>, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert(
            "token_hash".to_string(),
            Value::String(token_hash.to_string()),
        );
        let row = self
            .inner
            .get(philand_table::table::PASSWORD_RESET_TOKENS, &filters)
            .await
            .map_err(map_storage_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let out = map_to_db_password_reset(row);
        if out.used_at.is_some() || out.expires_at <= Utc::now() {
            return Ok(None);
        }
        Ok(Some(out))
    }

    pub async fn mark_password_reset_token_used(&self, id: &str) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert(
            "used_at".to_string(),
            Value::String(fmt_db_time(Utc::now())),
        );
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(id.to_string()));
        self.inner
            .update(philand_table::table::PASSWORD_RESET_TOKENS, &data, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn set_user_type(
        &self,
        user_id: &str,
        user_type: UserType,
    ) -> Result<(), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let sql = format!("UPDATE {users} SET user_type = ? WHERE id = ?");
        sqlx::query(&sql)
            .bind(user_type_to_db(user_type))
            .bind(user_id)
            .execute(&*self.pool)
            .await?;
        Ok(())
    }

    pub async fn update_user_password(
        &self,
        user_id: &str,
        new_password_hash: &str,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();
        data.insert(
            "password_hash".to_string(),
            Value::String(new_password_hash.to_string()),
        );
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(user_id.to_string()));
        self.inner
            .update(philand_table::table::USERS, &data, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn update_user_profile(
        &self,
        user_id: &str,
        display_name: Option<&str>,
        avatar: Option<&str>,
        bio: Option<&str>,
        timezone: Option<&str>,
        locale: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let mut data = Map::new();

        if let Some(v) = display_name {
            data.insert(
                "display_name".to_string(),
                Value::String(v.trim().to_string()),
            );
        }

        if let Some(v) = avatar {
            if v.trim().is_empty() {
                data.insert("avatar".to_string(), Value::Null);
            } else {
                data.insert("avatar".to_string(), Value::String(v.trim().to_string()));
            }
        }

        if let Some(v) = bio {
            if v.trim().is_empty() {
                data.insert("bio".to_string(), Value::Null);
            } else {
                data.insert("bio".to_string(), Value::String(v.trim().to_string()));
            }
        }

        if let Some(v) = timezone {
            data.insert("timezone".to_string(), Value::String(v.trim().to_string()));
        }

        if let Some(v) = locale {
            data.insert("locale".to_string(), Value::String(v.trim().to_string()));
        }

        if data.is_empty() {
            return Ok(());
        }

        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(user_id.to_string()));
        self.inner
            .update(philand_table::table::USERS, &data, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    pub async fn find_org_member_role(
        &self,
        org_id: &str,
        user_id: &str,
    ) -> Result<Option<OrgRole>, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("org_id".to_string(), Value::String(org_id.to_string()));
        filters.insert("user_id".to_string(), Value::String(user_id.to_string()));
        filters.insert(
            "status".to_string(),
            Value::String(member_status_to_db(MemberStatus::MsActive).to_string()),
        );
        let row = self
            .inner
            .get(philand_table::table::ORGANIZATION_MEMBERS, &filters)
            .await
            .map_err(map_storage_error)?;
        Ok(row.map(|r| org_role_from_db(&string_field(&r, "org_role"))))
    }

    pub async fn list_org_members(&self, org_id: &str) -> Result<Vec<OrgMemberRow>, sqlx::Error> {
        let org_members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let users = table_name(philand_table::table::USERS);

        let rows = sqlx::query(&format!(
            "SELECT om.user_id, u.email, u.display_name, u.avatar, om.org_role, om.status, om.joined_at \
             FROM {org_members} om \
             INNER JOIN {users} u ON om.user_id = BINARY u.id \
             WHERE BINARY om.org_id = BINARY ? \
             ORDER BY om.joined_at ASC"
        ))
        .bind(org_id)
        .fetch_all(&*self.pool)
        .await?;

        let out = rows
            .into_iter()
            .map(|row| -> Result<OrgMemberRow, sqlx::Error> {
                Ok(OrgMemberRow {
                    user_id: row.try_get("user_id")?,
                    email: row.try_get("email")?,
                    display_name: row.try_get("display_name")?,
                    avatar: row.try_get("avatar")?,
                    role: org_role_from_db(&row.try_get::<String, _>("org_role")?),
                    status: member_status_from_db(&row.try_get::<String, _>("status")?),
                    joined_at: row
                        .try_get::<DateTime<Utc>, _>("joined_at")
                        .map(|dt| dt.timestamp())
                        .unwrap_or(0),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(out)
    }

    pub async fn upsert_organization_invitation(
        &self,
        params: UpsertOrganizationInvitationParams<'_>,
    ) -> Result<(), sqlx::Error> {
        // Atomic upsert via INSERT … ON DUPLICATE KEY UPDATE.
        // Relies on UNIQUE KEY uk_org_email (org_id, invitee_email) in organization_invitations.
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);

        sqlx::query(&format!(
            "INSERT INTO {invitations} \
             (id, org_id, inviter_id, invitee_email, org_role, token_hash, status, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE \
               id = VALUES(id), \
               inviter_id = VALUES(inviter_id), \
               org_role = VALUES(org_role), \
               token_hash = VALUES(token_hash), \
               status = VALUES(status), \
               expires_at = VALUES(expires_at)"
        ))
        .bind(params.id)
        .bind(params.org_id)
        .bind(params.inviter_id)
        .bind(params.invitee_email)
        .bind(org_role_to_db(params.org_role))
        .bind(params.token_hash)
        .bind(invitation_status_to_db(params.status))
        .bind(fmt_db_time(params.expires_at))
        .execute(&*self.pool)
        .await
        .map(|_| ())
    }

    pub async fn find_valid_invitation_by_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<OrganizationInvitationRow>, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert(
            "token_hash".to_string(),
            Value::String(token_hash.to_string()),
        );
        let row = self
            .inner
            .get(philand_table::table::ORGANIZATION_INVITATIONS, &filters)
            .await
            .map_err(map_storage_error)?;
        let Some(row) = row else {
            return Ok(None);
        };

        let status = invitation_status_from_db(&string_field(&row, "status"));
        let expires_at = datetime_field(&row, "expires_at").timestamp();
        if status != InvitationStatus::IsPending || expires_at <= Utc::now().timestamp() {
            return Ok(None);
        }

        Ok(Some(OrganizationInvitationRow {
            id: string_field(&row, "id"),
            org_id: string_field(&row, "org_id"),
            inviter_id: string_field(&row, "inviter_id"),
            invitee_email: string_field(&row, "invitee_email"),
            org_role: org_role_from_db(&string_field(&row, "org_role")),
            status,
            expires_at,
            created_at: datetime_field(&row, "created_at").timestamp(),
        }))
    }

    pub async fn find_user_by_email_active_member_of_org(
        &self,
        org_id: &str,
        email: &str,
    ) -> Result<bool, sqlx::Error> {
        let Some(user) = self.find_user_by_email(email).await? else {
            return Ok(false);
        };

        let mut filters = Map::new();
        filters.insert("org_id".to_string(), Value::String(org_id.to_string()));
        filters.insert("user_id".to_string(), Value::String(user.id));
        filters.insert(
            "status".to_string(),
            Value::String(member_status_to_db(MemberStatus::MsActive).to_string()),
        );
        Ok(self
            .inner
            .get(philand_table::table::ORGANIZATION_MEMBERS, &filters)
            .await
            .map_err(map_storage_error)?
            .is_some())
    }

    pub async fn accept_invitation_for_user(
        &self,
        invitation_id: &str,
        org_id: &str,
        user_id: &str,
        role: OrgRole,
    ) -> Result<(), sqlx::Error> {
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let members = table_name(philand_table::table::ORGANIZATION_MEMBERS);

        let mut tx = self.pool.begin().await?;

        sqlx::query(&format!("UPDATE {invitations} SET status = ? WHERE id = ?"))
            .bind(invitation_status_to_db(InvitationStatus::IsAccepted))
            .bind(invitation_id)
            .execute(&mut *tx)
            .await?;

        // Upsert membership atomically.
        // Relies on the PRIMARY KEY (org_id, user_id) in organization_members.
        sqlx::query(&format!(
            "INSERT INTO {members} (org_id, user_id, org_role, status) VALUES (?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE org_role = VALUES(org_role), status = VALUES(status)"
        ))
        .bind(org_id)
        .bind(user_id)
        .bind(org_role_to_db(role))
        .bind(member_status_to_db(MemberStatus::MsActive))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(())
    }

    pub async fn update_org_member_role(
        &self,
        org_id: &str,
        user_id: &str,
        new_role: OrgRole,
    ) -> Result<u64, sqlx::Error> {
        let mut data = Map::new();
        data.insert(
            "org_role".to_string(),
            Value::String(org_role_to_db(new_role).to_string()),
        );
        let mut filters = Map::new();
        filters.insert("org_id".to_string(), Value::String(org_id.to_string()));
        filters.insert("user_id".to_string(), Value::String(user_id.to_string()));
        filters.insert(
            "status".to_string(),
            Value::String(member_status_to_db(MemberStatus::MsActive).to_string()),
        );
        self.inner
            .update(philand_table::table::ORGANIZATION_MEMBERS, &data, &filters)
            .await
            .map_err(map_storage_error)
    }

    pub async fn remove_org_member(&self, org_id: &str, user_id: &str) -> Result<u64, sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("org_id".to_string(), Value::String(org_id.to_string()));
        filters.insert("user_id".to_string(), Value::String(user_id.to_string()));
        self.inner
            .delete(philand_table::table::ORGANIZATION_MEMBERS, &filters)
            .await
            .map_err(map_storage_error)
    }

    pub async fn transfer_org_ownership(
        &self,
        org_id: &str,
        current_owner_id: &str,
        new_owner_id: &str,
    ) -> Result<(), sqlx::Error> {
        let members = table_name(philand_table::table::ORGANIZATION_MEMBERS);
        let organizations = table_name(philand_table::table::ORGANIZATIONS);

        let mut tx = self.pool.begin().await?;

        // Demote current owner to admin.
        sqlx::query(&format!(
            "UPDATE {members} SET org_role = ? WHERE org_id = ? AND user_id = ?"
        ))
        .bind(org_role_to_db(OrgRole::OrAdmin))
        .bind(org_id)
        .bind(current_owner_id)
        .execute(&mut *tx)
        .await?;

        // Promote new owner.
        sqlx::query(&format!(
            "UPDATE {members} SET org_role = ? WHERE org_id = ? AND user_id = ?"
        ))
        .bind(org_role_to_db(OrgRole::OrOwner))
        .bind(org_id)
        .bind(new_owner_id)
        .execute(&mut *tx)
        .await?;

        // Update the canonical owner reference on the org row.
        sqlx::query(&format!(
            "UPDATE {organizations} SET owner_user_id = ? WHERE id = ?"
        ))
        .bind(new_owner_id)
        .bind(org_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn rename_organization(
        &self,
        org_id: &str,
        new_name: &str,
    ) -> Result<u64, sqlx::Error> {
        let mut data = Map::new();
        data.insert(
            "name".to_string(),
            Value::String(new_name.trim().to_string()),
        );
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(org_id.to_string()));
        self.inner
            .update(philand_table::table::ORGANIZATIONS, &data, &filters)
            .await
            .map_err(map_storage_error)
    }

    pub async fn find_pending_invitations_by_org(
        &self,
        org_id: &str,
    ) -> Result<Vec<OrganizationInvitationRow>, sqlx::Error> {
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let pending = invitation_status_to_db(InvitationStatus::IsPending);

        let rows = sqlx::query(&format!(
            "SELECT id, org_id, inviter_id, invitee_email, org_role, status, expires_at, created_at \
             FROM {invitations} \
             WHERE org_id = ? AND status = ? AND expires_at > NOW() \
             ORDER BY created_at DESC"
        ))
        .bind(org_id)
        .bind(pending)
        .fetch_all(&*self.pool)
        .await?;

        rows.into_iter()
            .map(|row| -> Result<OrganizationInvitationRow, sqlx::Error> {
                Ok(OrganizationInvitationRow {
                    id: row.try_get("id")?,
                    org_id: row.try_get("org_id")?,
                    inviter_id: row.try_get("inviter_id")?,
                    invitee_email: row.try_get("invitee_email")?,
                    org_role: org_role_from_db(&row.try_get::<String, _>("org_role")?),
                    status: invitation_status_from_db(&row.try_get::<String, _>("status")?),
                    expires_at: row
                        .try_get::<DateTime<Utc>, _>("expires_at")
                        .map(|dt| dt.timestamp())
                        .unwrap_or(0),
                    created_at: row
                        .try_get::<DateTime<Utc>, _>("created_at")
                        .map(|dt| dt.timestamp())
                        .unwrap_or(0),
                })
            })
            .collect::<Result<Vec<_>, _>>()
    }

    /// Pending, unexpired invitations sent to `email`, newest first.
    pub async fn find_pending_invitations_for_email(
        &self,
        email: &str,
    ) -> Result<Vec<MyInvitationRow>, sqlx::Error> {
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let orgs = table_name(philand_table::table::ORGANIZATIONS);
        let users = table_name(philand_table::table::USERS);
        let rows = sqlx::query(&format!(
            "SELECT i.id, i.org_id, COALESCE(o.name, '') AS org_name, \
                    COALESCE(NULLIF(u.display_name, ''), '') AS inviter_name, \
                    i.org_role, i.expires_at, i.created_at \
             FROM {invitations} i \
             LEFT JOIN {orgs} o ON o.id = i.org_id \
             LEFT JOIN {users} u ON u.id = i.inviter_id \
             WHERE LOWER(i.invitee_email) = LOWER(?) AND i.status = ? AND i.expires_at > NOW() \
             ORDER BY i.created_at DESC"
        ))
        .bind(email.trim())
        .bind(invitation_status_to_db(InvitationStatus::IsPending))
        .fetch_all(&*self.pool)
        .await?;

        rows.into_iter()
            .map(|row| -> Result<MyInvitationRow, sqlx::Error> {
                Ok(MyInvitationRow {
                    id: row.try_get("id")?,
                    org_id: row.try_get("org_id")?,
                    org_name: row.try_get("org_name")?,
                    inviter_name: row.try_get("inviter_name")?,
                    org_role: org_role_from_db(&row.try_get::<String, _>("org_role")?),
                    expires_at: row
                        .try_get::<DateTime<Utc>, _>("expires_at")
                        .map(|dt| dt.timestamp())
                        .unwrap_or(0),
                    created_at: row
                        .try_get::<DateTime<Utc>, _>("created_at")
                        .map(|dt| dt.timestamp())
                        .unwrap_or(0),
                })
            })
            .collect()
    }

    /// The pending, unexpired invitation `invitation_id` if it is addressed to `email`.
    pub async fn find_pending_invitation_for_email(
        &self,
        invitation_id: &str,
        email: &str,
    ) -> Result<Option<OrganizationInvitationRow>, sqlx::Error> {
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let row = sqlx::query(&format!(
            "SELECT id, org_id, inviter_id, invitee_email, org_role, status, expires_at, created_at \
             FROM {invitations} \
             WHERE id = ? AND LOWER(invitee_email) = LOWER(?) AND status = ? AND expires_at > NOW()"
        ))
        .bind(invitation_id)
        .bind(email.trim())
        .bind(invitation_status_to_db(InvitationStatus::IsPending))
        .fetch_optional(&*self.pool)
        .await?;
        row.map(|row| -> Result<OrganizationInvitationRow, sqlx::Error> {
            Ok(OrganizationInvitationRow {
                id: row.try_get("id")?,
                org_id: row.try_get("org_id")?,
                inviter_id: row.try_get("inviter_id")?,
                invitee_email: row.try_get("invitee_email")?,
                org_role: org_role_from_db(&row.try_get::<String, _>("org_role")?),
                status: invitation_status_from_db(&row.try_get::<String, _>("status")?),
                expires_at: row
                    .try_get::<DateTime<Utc>, _>("expires_at")
                    .map(|dt| dt.timestamp())
                    .unwrap_or(0),
                created_at: row
                    .try_get::<DateTime<Utc>, _>("created_at")
                    .map(|dt| dt.timestamp())
                    .unwrap_or(0),
            })
        })
        .transpose()
    }

    /// The invitee turns a pending invitation down. Stored as `revoked`: there is no separate
    /// "declined" status, and either way the invitation can no longer be used.
    pub async fn decline_invitation(
        &self,
        invitation_id: &str,
        email: &str,
    ) -> Result<u64, sqlx::Error> {
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let result = sqlx::query(&format!(
            "UPDATE {invitations} SET status = ? \
             WHERE id = ? AND LOWER(invitee_email) = LOWER(?) AND status = ?"
        ))
        .bind(invitation_status_to_db(InvitationStatus::IsRevoked))
        .bind(invitation_id)
        .bind(email.trim())
        .bind(invitation_status_to_db(InvitationStatus::IsPending))
        .execute(&*self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn revoke_invitation(
        &self,
        org_id: &str,
        invitation_id: &str,
    ) -> Result<u64, sqlx::Error> {
        let invitations = table_name(philand_table::table::ORGANIZATION_INVITATIONS);
        let result = sqlx::query(&format!(
            "UPDATE {invitations} SET status = ? WHERE id = ? AND org_id = ? AND status = ?"
        ))
        .bind(invitation_status_to_db(InvitationStatus::IsRevoked))
        .bind(invitation_id)
        .bind(org_id)
        .bind(invitation_status_to_db(InvitationStatus::IsPending))
        .execute(&*self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    // -----------------------------------------------------------------------
    // Platform settings (encrypted secrets + non-secret JSON config)
    // -----------------------------------------------------------------------

    pub async fn upsert_platform_setting(
        &self,
        key: &str,
        value_ciphertext: &str,
        updated_by: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let table = table_name(philand_table::table::PLATFORM_SETTINGS);
        sqlx::query(&format!(
            "INSERT INTO {table} (`key`, value_ciphertext, updated_by) VALUES (?, ?, ?) \
             ON DUPLICATE KEY UPDATE value_ciphertext = VALUES(value_ciphertext), updated_by = VALUES(updated_by)"
        ))
        .bind(key)
        .bind(value_ciphertext)
        .bind(updated_by)
        .execute(&*self.pool)
        .await
        .map(|_| ())
    }

    pub async fn get_platform_setting(
        &self,
        key: &str,
    ) -> Result<Option<PlatformSettingRow>, sqlx::Error> {
        let table = table_name(philand_table::table::PLATFORM_SETTINGS);
        let row: Option<(String, String, Option<String>)> = sqlx::query_as(&format!(
            "SELECT `key`, value_ciphertext, updated_by FROM {table} WHERE `key` = ?"
        ))
        .bind(key)
        .fetch_optional(&*self.pool)
        .await?;
        Ok(
            row.map(|(key, value_ciphertext, updated_by)| PlatformSettingRow {
                key,
                value_ciphertext,
                updated_by,
            }),
        )
    }

    pub async fn delete_platform_setting(&self, key: &str) -> Result<u64, sqlx::Error> {
        let table = table_name(philand_table::table::PLATFORM_SETTINGS);
        let res = sqlx::query(&format!("DELETE FROM {table} WHERE `key` = ?"))
            .bind(key)
            .execute(&*self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn upsert_platform_setting_public(
        &self,
        key: &str,
        value_json: &serde_json::Value,
        updated_by: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let table = table_name(philand_table::table::PLATFORM_SETTINGS_PUBLIC);
        let value_str =
            serde_json::to_string(value_json).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        sqlx::query(&format!(
            "INSERT INTO {table} (`key`, value_json, updated_by) VALUES (?, ?, ?) \
             ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_by = VALUES(updated_by)"
        ))
        .bind(key)
        .bind(value_str)
        .bind(updated_by)
        .execute(&*self.pool)
        .await
        .map(|_| ())
    }

    pub async fn get_platform_setting_public(
        &self,
        key: &str,
    ) -> Result<Option<PlatformSettingPublicRow>, sqlx::Error> {
        let table = table_name(philand_table::table::PLATFORM_SETTINGS_PUBLIC);
        // MySQL JSON columns need sqlx::types::Json to decode; binding to a
        // bare String fails with "Rust type String is not compatible with
        // SQL type JSON".
        let row: Option<(String, sqlx::types::Json<serde_json::Value>, Option<String>)> =
            sqlx::query_as(&format!(
                "SELECT `key`, value_json, updated_by FROM {table} WHERE `key` = ?"
            ))
            .bind(key)
            .fetch_optional(&*self.pool)
            .await?;
        let Some((key, value_json, updated_by)) = row else {
            return Ok(None);
        };
        Ok(Some(PlatformSettingPublicRow {
            key,
            value_json: value_json.0,
            updated_by,
        }))
    }

    // -----------------------------------------------------------------------
    // Password-change OTPs
    // -----------------------------------------------------------------------

    pub async fn insert_password_change_otp(
        &self,
        id: &str,
        user_id: &str,
        otp_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        let table = table_name(philand_table::table::PASSWORD_CHANGE_OTPS);
        sqlx::query(&format!(
            "INSERT INTO {table} (id, user_id, otp_hash, expires_at) VALUES (?, ?, ?, ?)"
        ))
        .bind(id)
        .bind(user_id)
        .bind(otp_hash)
        .bind(fmt_db_time(expires_at))
        .execute(&*self.pool)
        .await
        .map(|_| ())
    }

    /// Returns the latest active (unused + unexpired) OTP for the user, or
    /// `None` if no active row exists.
    pub async fn find_active_password_change_otp(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordChangeOtpRow>, sqlx::Error> {
        type OtpRow = (
            String,
            String,
            String,
            chrono::DateTime<chrono::Utc>,
            u8,
            u8,
            Option<chrono::DateTime<chrono::Utc>>,
            chrono::DateTime<chrono::Utc>,
        );
        let table = table_name(philand_table::table::PASSWORD_CHANGE_OTPS);
        let row: Option<OtpRow> = sqlx::query_as(&format!(
            "SELECT id, user_id, otp_hash, expires_at, attempts, max_attempts, used_at, created_at \
             FROM {table} \
             WHERE user_id = ? AND used_at IS NULL AND expires_at > NOW() \
             ORDER BY created_at DESC LIMIT 1"
        ))
        .bind(user_id)
        .fetch_optional(&*self.pool)
        .await?;
        Ok(row.map(
            |(id, user_id, otp_hash, expires_at, attempts, max_attempts, used_at, created_at)| {
                PasswordChangeOtpRow {
                    id,
                    user_id,
                    otp_hash,
                    expires_at,
                    attempts,
                    max_attempts,
                    used_at,
                    created_at,
                }
            },
        ))
    }

    pub async fn increment_otp_attempts(&self, id: &str) -> Result<u8, sqlx::Error> {
        let table = table_name(philand_table::table::PASSWORD_CHANGE_OTPS);
        let result = sqlx::query(&format!(
            "UPDATE {table} SET attempts = attempts + 1 WHERE id = ?"
        ))
        .bind(id)
        .execute(&*self.pool)
        .await?;
        let count = result.rows_affected();
        if count == 0 {
            return Err(sqlx::Error::RowNotFound);
        }
        let row: (u8,) = sqlx::query_as(&format!("SELECT attempts FROM {table} WHERE id = ?"))
            .bind(id)
            .fetch_one(&*self.pool)
            .await?;
        Ok(row.0)
    }

    pub async fn mark_password_change_otp_used(&self, id: &str) -> Result<(), sqlx::Error> {
        let table = table_name(philand_table::table::PASSWORD_CHANGE_OTPS);
        sqlx::query(&format!(
            "UPDATE {table} SET used_at = ? WHERE id = ? AND used_at IS NULL"
        ))
        .bind(fmt_db_time(Utc::now()))
        .bind(id)
        .execute(&*self.pool)
        .await
        .map(|_| ())
    }

    /// Invalidate any pending OTPs for the user. Called before issuing a new
    /// one so only one active OTP exists per user at any time.
    pub async fn invalidate_pending_otps_for_user(
        &self,
        user_id: &str,
    ) -> Result<u64, sqlx::Error> {
        let table = table_name(philand_table::table::PASSWORD_CHANGE_OTPS);
        let res = sqlx::query(&format!(
            "UPDATE {table} SET used_at = ? WHERE user_id = ? AND used_at IS NULL AND expires_at > NOW()"
        ))
        .bind(fmt_db_time(Utc::now()))
        .bind(user_id)
        .execute(&*self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Hard-delete a user row (admin only — caller must have already checked guards).
    pub async fn delete_user(&self, user_id: &str) -> Result<(), sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(user_id.to_string()));
        self.inner
            .delete(philand_table::table::USERS, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    /// Hard-delete an organization row (admin only — caller must have already checked guards).
    pub async fn delete_organization(&self, org_id: &str) -> Result<(), sqlx::Error> {
        let mut filters = Map::new();
        filters.insert("id".to_string(), Value::String(org_id.to_string()));
        self.inner
            .delete(philand_table::table::ORGANIZATIONS, &filters)
            .await
            .map(|_| ())
            .map_err(map_storage_error)
    }

    // -----------------------------------------------------------------------
    // Google OAuth
    // -----------------------------------------------------------------------

    pub async fn find_user_by_google_id(
        &self,
        google_id: &str,
    ) -> Result<Option<DbUser>, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let row = sqlx::query_as::<_, DbUser>(&format!(
            "SELECT * FROM {users} WHERE google_id = ? LIMIT 1"
        ))
        .bind(google_id)
        .fetch_optional(&*self.pool)
        .await?;
        Ok(row)
    }

    pub async fn link_google_to_user(
        &self,
        user_id: &str,
        google_id: &str,
        google_email: &str,
    ) -> Result<(), sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        sqlx::query(&format!(
            "UPDATE {users} SET google_id = ?, google_email = ? WHERE id = ?"
        ))
        .bind(google_id)
        .bind(google_email)
        .bind(user_id)
        .execute(&*self.pool)
        .await?;

        // Also upsert into oauth providers table
        let id = uuid::Uuid::new_v4().to_string();
        let now = philand_time::now_unix();
        sqlx::query(
            "INSERT INTO user_oauth_providers (id, user_id, provider, provider_id, email, created_at)
             VALUES (?, ?, 'google', ?, ?, ?)
             ON DUPLICATE KEY UPDATE email = VALUES(email)"
        )
        .bind(&id).bind(user_id).bind(google_id).bind(google_email).bind(now)
        .execute(&*self.pool)
        .await?;

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_google_user_with_default_organization(
        &self,
        user_id: &str,
        email: &str,
        display_name: &str,
        avatar_url: Option<&str>,
        google_id: &str,
        user_type: crate::pb::shared::user::UserType,
        user_status: crate::pb::common::base::BaseStatus,
        org_id: &str,
        org_name: &str,
        org_role: crate::pb::shared::organization::OrgRole,
        membership_status: crate::pb::shared::organization::MemberStatus,
    ) -> Result<DbUser, sqlx::Error> {
        let users = table_name(philand_table::table::USERS);
        let organizations = table_name(philand_table::table::ORGANIZATIONS);
        let organization_members = table_name(philand_table::table::ORGANIZATION_MEMBERS);

        let mut tx = self.pool.begin().await?;

        sqlx::query(&format!(
            "INSERT INTO {users} (id, email, password_hash, display_name, avatar, google_id, google_email, user_type, status)
             VALUES (?, ?, '', ?, ?, ?, ?, ?, ?)"
        ))
        .bind(user_id)
        .bind(email)
        .bind(display_name)
        .bind(avatar_url)
        .bind(google_id)
        .bind(email)
        .bind(user_type_to_db(user_type))
        .bind(base_status_to_db(user_status))
        .execute(&mut *tx)
        .await?;

        sqlx::query(&format!(
            "INSERT INTO {organizations} (id, name, owner_user_id, status) VALUES (?, ?, ?, ?)"
        ))
        .bind(org_id)
        .bind(org_name)
        .bind(user_id)
        .bind(base_status_to_db(
            crate::pb::common::base::BaseStatus::BsActive,
        ))
        .execute(&mut *tx)
        .await?;

        sqlx::query(&format!(
            "INSERT INTO {organization_members} (org_id, user_id, org_role, status) VALUES (?, ?, ?, ?)"
        ))
        .bind(org_id)
        .bind(user_id)
        .bind(org_role_to_db(org_role))
        .bind(member_status_to_db(membership_status))
        .execute(&mut *tx)
        .await?;

        // Insert oauth provider row
        let provider_id = uuid::Uuid::new_v4().to_string();
        let now = philand_time::now_unix();
        sqlx::query(
            "INSERT INTO user_oauth_providers (id, user_id, provider, provider_id, email, created_at)
             VALUES (?, ?, 'google', ?, ?, ?)"
        )
        .bind(&provider_id).bind(user_id).bind(google_id).bind(email).bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.find_user_by_id(user_id)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }
}

fn map_storage_error(err: philand_storage::StorageError) -> sqlx::Error {
    match err {
        philand_storage::StorageError::Sqlx(e) => e,
        // sqlx 0.7 does not expose an `Other` variant; Protocol is the closest
        // semantic fit for non-database errors surfaced through the storage layer.
        other => sqlx::Error::Protocol(other.to_string()),
    }
}

fn map_to_db_user(row: Map<String, Value>) -> DbUser {
    DbUser {
        id: string_field(&row, "id"),
        email: string_field(&row, "email"),
        password_hash: string_field(&row, "password_hash"),
        display_name: opt_string_field(&row, "display_name"),
        avatar: opt_string_field(&row, "avatar"),
        bio: opt_string_field(&row, "bio"),
        timezone: string_field(&row, "timezone"),
        locale: string_field(&row, "locale"),
        user_type: string_field(&row, "user_type"),
        status: string_field(&row, "status"),
        google_id: opt_string_field(&row, "google_id"),
        google_email: opt_string_field(&row, "google_email"),
        google_avatar: opt_string_field(&row, "google_avatar"),
        created_at: datetime_field(&row, "created_at"),
        updated_at: datetime_field(&row, "updated_at"),
        deleted_at: opt_datetime_field(&row, "deleted_at"),
        created_by: opt_string_field(&row, "created_by"),
        updated_by: opt_string_field(&row, "updated_by"),
        last_login_at: opt_datetime_field(&row, "last_login_at"),
        last_seen_at: opt_datetime_field(&row, "last_seen_at"),
        login_count: opt_u32_field(&row, "login_count"),
        failed_login_count: opt_u32_field(&row, "failed_login_count"),
        tokens_valid_after: opt_datetime_field(&row, "tokens_valid_after"),
    }
}

fn opt_u32_field(row: &Map<String, Value>, key: &str) -> Option<u32> {
    row.get(key).and_then(|v| match v {
        Value::Number(n) => n.as_u64().map(|n| n as u32),
        Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

fn map_to_db_password_reset(row: Map<String, Value>) -> DbPasswordResetToken {
    DbPasswordResetToken {
        id: string_field(&row, "id"),
        user_id: string_field(&row, "user_id"),
        token_hash: string_field(&row, "token_hash"),
        expires_at: datetime_field(&row, "expires_at"),
        used_at: opt_datetime_field(&row, "used_at"),
        created_at: datetime_field(&row, "created_at"),
    }
}

fn map_to_db_organization(row: Map<String, Value>) -> DbOrganization {
    DbOrganization {
        id: string_field(&row, "id"),
        name: string_field(&row, "name"),
        owner_user_id: string_field(&row, "owner_user_id"),
        status: string_field(&row, "status"),
        created_at: datetime_field(&row, "created_at"),
        updated_at: datetime_field(&row, "updated_at"),
        deleted_at: opt_datetime_field(&row, "deleted_at"),
        created_by: opt_string_field(&row, "created_by"),
        updated_by: opt_string_field(&row, "updated_by"),
    }
}

fn string_field(row: &Map<String, Value>, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn opt_string_field(row: &Map<String, Value>, key: &str) -> Option<String> {
    row.get(key)
        .and_then(Value::as_str)
        .map(std::string::ToString::to_string)
}

fn datetime_field(row: &Map<String, Value>, key: &str) -> DateTime<Utc> {
    opt_datetime_field(row, key).unwrap_or_else(|| {
        tracing::warn!(
            "Missing or unparseable datetime field '{}'; using epoch as sentinel",
            key
        );
        DateTime::<Utc>::UNIX_EPOCH
    })
}

fn opt_datetime_field(row: &Map<String, Value>, key: &str) -> Option<DateTime<Utc>> {
    row.get(key).and_then(Value::as_str).and_then(|s| {
        // Try RFC3339 first (e.g. "2023-01-15T10:30:00+00:00").
        chrono::DateTime::parse_from_rfc3339(s)
            .map(|dt| dt.with_timezone(&Utc))
            .ok()
            // Fall back to MySQL DATETIME format (e.g. "2023-01-15 10:30:00").
            .or_else(|| {
                chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
                    .ok()
                    .map(|dt| dt.and_utc())
            })
    })
}

fn fmt_db_time(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn table_name(full_name: &str) -> String {
    let mut parts = full_name.split('.');
    let db = parts.next().unwrap_or("philand");
    let table = parts.next().unwrap_or(full_name);
    format!("`{db}`.`{table}`")
}

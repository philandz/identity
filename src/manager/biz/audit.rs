//! Super-admin audit trail, sign-in activity helpers and step-up checks.

use chrono::{DateTime, Utc};
use tonic::Status;

use crate::converters::org_role_from_db;
use crate::manager::biz::authz::Permission;
use crate::manager::repository::{AuditLogQuery, DbAuditLog, NewAuditLog};
use crate::manager::validate;
use crate::pb::service::identity::{
    AuditLog, ListAuditLogsRequest, ListAuditLogsResponse, ListUserMembershipsAdminResponse,
    PageMeta, RecordAuditLogRequest, RecordAuditLogResponse, UserMembershipView,
    VerifyAdminPasswordResponse,
};

use super::IdentityBiz;

/// Audit rows are kept for this many days.
pub const AUDIT_RETENTION_DAYS: i64 = 365;

impl From<DbAuditLog> for AuditLog {
    fn from(r: DbAuditLog) -> Self {
        AuditLog {
            id: r.id,
            actor_id: r.actor_id,
            actor_email: r.actor_email,
            action: r.action,
            method: r.method,
            path: r.path,
            target_type: r.target_type,
            target_id: r.target_id,
            status_code: i32::from(r.status_code),
            payload: r.payload.unwrap_or_default(),
            ip: r.ip,
            user_agent: r.user_agent,
            request_id: r.request_id,
            created_at: r.created_at.timestamp_millis(),
        }
    }
}

fn ms_to_dt(ms: Option<i64>) -> Option<DateTime<Utc>> {
    ms.filter(|v| *v > 0)
        .and_then(DateTime::<Utc>::from_timestamp_millis)
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

impl IdentityBiz {
    /// Store one audit row. The actor is the verified caller, never a field
    /// of the request, so a client cannot write rows on someone else's behalf.
    pub async fn record_audit_log(
        &self,
        caller_id: &str,
        caller_email: &str,
        req: RecordAuditLogRequest,
    ) -> Result<RecordAuditLogResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        if req.action.trim().is_empty() || req.method.trim().is_empty() {
            return Err(Status::invalid_argument("action and method are required"));
        }
        let id = self
            .repo
            .insert_audit_log(&NewAuditLog {
                actor_id: caller_id,
                actor_email: caller_email,
                action: req.action.trim(),
                method: req.method.trim(),
                path: &req.path,
                target_type: &req.target_type,
                target_id: &req.target_id,
                status_code: req.status_code,
                payload: &req.payload,
                ip: &req.ip,
                user_agent: &req.user_agent,
                request_id: &req.request_id,
            })
            .await
            .map_err(Self::map_internal_error)?;
        Ok(RecordAuditLogResponse { id })
    }

    pub async fn list_audit_logs(
        &self,
        caller_id: &str,
        req: ListAuditLogsRequest,
    ) -> Result<ListAuditLogsResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        let page = req.page.unwrap_or(1).max(1);
        let page_size = req.page_size.unwrap_or(25).clamp(1, 100);
        let q = AuditLogQuery {
            actor_id: non_empty(req.actor_id),
            action: non_empty(req.action),
            target_type: non_empty(req.target_type),
            target_id: non_empty(req.target_id),
            query: non_empty(req.query),
            from: ms_to_dt(req.from),
            to: ms_to_dt(req.to),
            page,
            page_size,
        };
        let (rows, total) = self
            .repo
            .list_audit_logs(&q)
            .await
            .map_err(Self::map_internal_error)?;
        let total_pages = ((total as f64) / (page_size as f64)).ceil() as i32;
        Ok(ListAuditLogsResponse {
            logs: rows.into_iter().map(Into::into).collect(),
            meta: Some(PageMeta {
                page,
                page_size,
                total_pages: total_pages.max(1),
                total_rows: total,
            }),
        })
    }

    pub async fn purge_old_audit_logs(&self) -> Result<u64, Status> {
        self.repo
            .purge_audit_logs_older_than(AUDIT_RETENTION_DAYS)
            .await
            .map_err(Self::map_internal_error)
    }

    pub async fn list_user_memberships_admin(
        &self,
        caller_id: &str,
        user_id: &str,
    ) -> Result<ListUserMembershipsAdminResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        validate::non_empty_id("user_id", user_id)?;
        let rows = self
            .repo
            .list_user_memberships(user_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(ListUserMembershipsAdminResponse {
            memberships: rows
                .into_iter()
                .map(|r| UserMembershipView {
                    org_id: r.org_id,
                    org_name: r.org_name,
                    role: org_role_from_db(&r.org_role) as i32,
                    status: r.status,
                    joined_at: r.joined_at.timestamp_millis(),
                    org_status: r.org_status,
                })
                .collect(),
        })
    }

    /// Step-up check: the caller re-enters their own password before a
    /// dangerous admin action. Google-only accounts have no password and get
    /// `failed_precondition` so the UI can tell them to set one.
    pub async fn verify_admin_password(
        &self,
        caller_id: &str,
        password: &str,
    ) -> Result<VerifyAdminPasswordResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        if password.is_empty() {
            return Err(Status::invalid_argument("password must not be empty"));
        }
        let user = self
            .repo
            .find_user_by_id(caller_id)
            .await
            .map_err(Self::map_internal_error)?
            .ok_or_else(|| Status::unauthenticated("User not found"))?;
        if user.password_hash.is_empty() {
            return Err(Status::failed_precondition(
                "This account has no password; set one in your profile first",
            ));
        }
        let ok = philand_crypto::verify_password(password, &user.password_hash)
            .map_err(Self::map_internal_error)?;
        if !ok {
            if let Err(e) = self.repo.record_login_failure(&user.id).await {
                tracing::warn!("record_login_failure failed: {e}");
            }
            return Err(Status::permission_denied("Incorrect password"));
        }
        Ok(VerifyAdminPasswordResponse { user_id: user.id })
    }

    /// Best-effort activity bookkeeping: never fails the sign-in itself.
    pub(super) async fn note_login_success(&self, user_id: &str) {
        if let Err(e) = self.repo.record_login_success(user_id).await {
            tracing::warn!("record_login_success failed: {e}");
        }
    }

    pub(super) async fn note_login_failure(&self, user_id: &str) {
        if let Err(e) = self.repo.record_login_failure(user_id).await {
            tracing::warn!("record_login_failure failed: {e}");
        }
    }

    pub(super) async fn note_seen(&self, user_id: &str) {
        if let Err(e) = self.repo.touch_last_seen(user_id).await {
            tracing::warn!("touch_last_seen failed: {e}");
        }
    }
}

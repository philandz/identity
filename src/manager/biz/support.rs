//! Super-admin support actions (force sign-out, password reset e-mail, e-mail
//! change, Google unlink, organization member and ownership changes) and the
//! session check the gateway relies on to enforce them.

use chrono::{DateTime, Utc};
use tonic::Status;

use crate::converters::{base_status_from_db, org_role_from_db};
use crate::manager::biz::authz::Permission;
use crate::manager::validate;
use crate::pb::common::base::BaseStatus;
use crate::pb::service::identity::{
    AdminActionResponse, CheckSessionResponse, GetUserResponse, OrganizationImpact,
};
use crate::pb::shared::organization::{MemberStatus, OrgRole};

use super::IdentityBiz;

/// Access tokens live 24 hours; used to estimate `iat` on tokens minted
/// before the claim existed.
const ACCESS_TOKEN_TTL_SECS: i64 = 24 * 60 * 60;

/// True when a token issued at `iat` (unix seconds; 0 = unknown, estimated
/// from `exp`) was issued before the account's cut-off.
pub fn issued_before_cutoff(iat: usize, exp: usize, cutoff: Option<DateTime<Utc>>) -> bool {
    let Some(cutoff) = cutoff else { return false };
    let issued = if iat > 0 {
        iat as i64
    } else {
        exp as i64 - ACCESS_TOKEN_TTL_SECS
    };
    issued < cutoff.timestamp()
}

fn ok(message: &str) -> AdminActionResponse {
    AdminActionResponse {
        message: message.to_string(),
    }
}

impl IdentityBiz {
    /// Signature, revocation, account state and admin cut-off, in that order.
    /// Every failure is `unauthenticated` so clients treat it as "sign in again".
    pub async fn check_session(&self, token: &str) -> Result<CheckSessionResponse, Status> {
        let claims = self.verify_jwt(token).await?;
        let user = self
            .repo
            .find_user_by_id(&claims.sub)
            .await
            .map_err(Self::map_internal_error)?
            .ok_or_else(|| Status::unauthenticated("Account no longer exists"))?;
        if matches!(
            base_status_from_db(&user.status),
            BaseStatus::BsDisabled | BaseStatus::BsBlocked | BaseStatus::BsDeleted
        ) {
            return Err(Status::unauthenticated("Account is disabled"));
        }
        if issued_before_cutoff(claims.iat, claims.exp, user.tokens_valid_after) {
            return Err(Status::unauthenticated("Session ended by an administrator"));
        }
        Ok(CheckSessionResponse { user_id: user.id })
    }

    async fn existing_user(&self, user_id: &str) -> Result<crate::converters::DbUser, Status> {
        validate::non_empty_id("user_id", user_id)?;
        self.repo
            .find_user_by_id(user_id)
            .await
            .map_err(Self::map_internal_error)?
            .ok_or_else(|| Status::not_found("User not found"))
    }

    /// Cut the user's sessions without touching anything else. Used directly
    /// and after disabling an account or changing its type.
    pub(super) async fn end_sessions(&self, user_id: &str) -> Result<(), Status> {
        self.repo
            .cut_tokens_now(user_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(())
    }

    pub async fn force_sign_out_user(
        &self,
        caller_id: &str,
        user_id: &str,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        if caller_id == user_id {
            return Err(Status::invalid_argument(
                "Use Sign out on your own account instead",
            ));
        }
        self.existing_user(user_id).await?;
        self.end_sessions(user_id).await?;
        Ok(ok("All sessions ended"))
    }

    pub async fn send_password_reset_admin(
        &self,
        caller_id: &str,
        user_id: &str,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        let user = self.existing_user(user_id).await?;
        if base_status_from_db(&user.status) != BaseStatus::BsActive {
            return Err(Status::failed_precondition(
                "Enable the account before sending a password reset",
            ));
        }
        self.forgot_password(&user.email).await?;
        Ok(ok("Password reset e-mail queued"))
    }

    pub async fn change_user_email_admin(
        &self,
        caller_id: &str,
        user_id: &str,
        email: &str,
    ) -> Result<GetUserResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        let email = email.trim().to_lowercase();
        validate::email(&email)?;
        let user = self.existing_user(user_id).await?;
        if user.email.eq_ignore_ascii_case(&email) {
            return Ok(GetUserResponse {
                user: Some(user.into()),
            });
        }
        if let Some(other) = self
            .repo
            .find_user_by_email(&email)
            .await
            .map_err(Self::map_internal_error)?
        {
            if other.id != user_id {
                return Err(Status::already_exists(
                    "Another account already uses this e-mail",
                ));
            }
        }
        self.repo
            .update_user_email(user_id, &email)
            .await
            .map_err(|e| {
                if self.repo.is_unique_violation(&e) {
                    Status::already_exists("Another account already uses this e-mail")
                } else {
                    Self::map_internal_error(e)
                }
            })?;
        // The e-mail is a claim in every issued token.
        self.end_sessions(user_id).await?;
        let user = self.existing_user(user_id).await?;
        Ok(GetUserResponse {
            user: Some(user.into()),
        })
    }

    pub async fn unlink_google_admin(
        &self,
        caller_id: &str,
        user_id: &str,
    ) -> Result<GetUserResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyUser)
            .await?;
        let user = self.existing_user(user_id).await?;
        if user.google_id.as_deref().unwrap_or("").is_empty() {
            return Err(Status::failed_precondition("No Google account is linked"));
        }
        if user.password_hash.is_empty() {
            return Err(Status::failed_precondition(
                "This account signs in only with Google; send a password reset first",
            ));
        }
        self.repo
            .unlink_google(user_id)
            .await
            .map_err(Self::map_internal_error)?;
        let user = self.existing_user(user_id).await?;
        Ok(GetUserResponse {
            user: Some(user.into()),
        })
    }

    // -----------------------------------------------------------------------
    // Organizations
    // -----------------------------------------------------------------------

    async fn existing_org(
        &self,
        org_id: &str,
    ) -> Result<crate::converters::DbOrganization, Status> {
        validate::non_empty_id("org_id", org_id)?;
        self.repo
            .find_organization_by_id(org_id)
            .await
            .map_err(Self::map_internal_error)?
            .ok_or_else(|| Status::not_found("Organization not found"))
    }

    pub async fn transfer_organization_owner_admin(
        &self,
        caller_id: &str,
        org_id: &str,
        new_owner_id: &str,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyOrganization)
            .await?;
        let org = self.existing_org(org_id).await?;
        let new_owner = self.existing_user(new_owner_id).await?;
        if org.owner_user_id == new_owner.id {
            return Err(Status::invalid_argument(
                "This user already owns the organization",
            ));
        }
        if base_status_from_db(&new_owner.status) != BaseStatus::BsActive {
            return Err(Status::failed_precondition(
                "The new owner's account is disabled",
            ));
        }
        // The new owner must be (or become) an active member first.
        match self
            .repo
            .find_org_membership_any(org_id, &new_owner.id)
            .await
            .map_err(Self::map_internal_error)?
        {
            None => self
                .repo
                .insert_organization_member(
                    org_id,
                    &new_owner.id,
                    OrgRole::OrAdmin,
                    MemberStatus::MsActive,
                )
                .await
                .map_err(Self::map_internal_error)?,
            Some(_) => {
                self.repo
                    .set_org_membership(
                        org_id,
                        &new_owner.id,
                        OrgRole::OrAdmin,
                        MemberStatus::MsActive,
                    )
                    .await
                    .map_err(Self::map_internal_error)?;
            }
        }
        self.repo
            .transfer_org_ownership(org_id, &org.owner_user_id, &new_owner.id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(ok("Ownership transferred"))
    }

    fn assignable_role(role: i32) -> Result<OrgRole, Status> {
        match OrgRole::try_from(role).unwrap_or(OrgRole::OrNone) {
            r @ (OrgRole::OrAdmin | OrgRole::OrMember) => Ok(r),
            OrgRole::OrOwner => Err(Status::invalid_argument(
                "Use transfer ownership to change the owner",
            )),
            OrgRole::OrNone => Err(Status::invalid_argument("role must be admin or member")),
        }
    }

    pub async fn add_org_member_admin(
        &self,
        caller_id: &str,
        org_id: &str,
        user_id: &str,
        role: i32,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyOrganization)
            .await?;
        let role = Self::assignable_role(role)?;
        self.existing_org(org_id).await?;
        let user = self.existing_user(user_id).await?;
        match self
            .repo
            .find_org_membership_any(org_id, &user.id)
            .await
            .map_err(Self::map_internal_error)?
        {
            Some((_, status)) if status == "active" => Err(Status::already_exists(
                "Already a member of this organization",
            )),
            Some(_) => {
                self.repo
                    .set_org_membership(org_id, &user.id, role, MemberStatus::MsActive)
                    .await
                    .map_err(Self::map_internal_error)?;
                Ok(ok("Member re-activated"))
            }
            None => {
                self.repo
                    .insert_organization_member(org_id, &user.id, role, MemberStatus::MsActive)
                    .await
                    .map_err(Self::map_internal_error)?;
                Ok(ok("Member added"))
            }
        }
    }

    async fn non_owner_member(&self, org_id: &str, user_id: &str) -> Result<(), Status> {
        let org = self.existing_org(org_id).await?;
        validate::non_empty_id("user_id", user_id)?;
        if org.owner_user_id == user_id {
            return Err(Status::failed_precondition(
                "Transfer ownership before changing the owner's membership",
            ));
        }
        let membership = self
            .repo
            .find_org_membership_any(org_id, user_id)
            .await
            .map_err(Self::map_internal_error)?;
        match membership {
            Some((role, _)) if org_role_from_db(&role) == OrgRole::OrOwner => {
                Err(Status::failed_precondition(
                    "Transfer ownership before changing the owner's membership",
                ))
            }
            Some(_) => Ok(()),
            None => Err(Status::not_found("Not a member of this organization")),
        }
    }

    pub async fn change_org_member_role_admin(
        &self,
        caller_id: &str,
        org_id: &str,
        user_id: &str,
        role: i32,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyOrganization)
            .await?;
        let role = Self::assignable_role(role)?;
        self.non_owner_member(org_id, user_id).await?;
        self.repo
            .set_org_membership(org_id, user_id, role, MemberStatus::MsActive)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(ok("Role updated"))
    }

    pub async fn remove_org_member_admin(
        &self,
        caller_id: &str,
        org_id: &str,
        user_id: &str,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyOrganization)
            .await?;
        self.non_owner_member(org_id, user_id).await?;
        self.repo
            .remove_org_member(org_id, user_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(ok("Member removed"))
    }

    pub async fn revoke_invitation_admin(
        &self,
        caller_id: &str,
        org_id: &str,
        invitation_id: &str,
    ) -> Result<AdminActionResponse, Status> {
        self.require_permission(caller_id, Permission::ManageAnyOrganization)
            .await?;
        self.existing_org(org_id).await?;
        validate::non_empty_id("invitation_id", invitation_id)?;
        let revoked = self
            .repo
            .revoke_invitation(org_id, invitation_id)
            .await
            .map_err(Self::map_internal_error)?;
        if revoked == 0 {
            return Err(Status::not_found(
                "Invitation not found or already processed",
            ));
        }
        Ok(ok("Invitation revoked"))
    }

    pub async fn organization_impact_admin(
        &self,
        caller_id: &str,
        org_id: &str,
    ) -> Result<OrganizationImpact, Status> {
        self.require_permission(caller_id, Permission::ManageAnyOrganization)
            .await?;
        self.existing_org(org_id).await?;
        let (active, pending) = self
            .repo
            .organization_counts(org_id)
            .await
            .map_err(Self::map_internal_error)?;
        Ok(OrganizationImpact {
            org_id: org_id.to_string(),
            active_members: active as i32,
            pending_invitations: pending as i32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> Option<DateTime<Utc>> {
        DateTime::<Utc>::from_timestamp(secs, 0)
    }

    #[test]
    fn no_cutoff_never_blocks() {
        assert!(!issued_before_cutoff(100, 200, None));
    }

    #[test]
    fn tokens_issued_before_cutoff_are_blocked() {
        assert!(issued_before_cutoff(1_000, 90_000, at(1_001)));
        assert!(!issued_before_cutoff(1_001, 90_000, at(1_001)));
        assert!(!issued_before_cutoff(2_000, 90_000, at(1_001)));
    }

    #[test]
    fn legacy_tokens_estimate_iat_from_exp() {
        // exp - 24h = 1_000
        let exp = (1_000 + ACCESS_TOKEN_TTL_SECS) as usize;
        assert!(issued_before_cutoff(0, exp, at(1_500)));
        assert!(!issued_before_cutoff(0, exp, at(900)));
    }
}

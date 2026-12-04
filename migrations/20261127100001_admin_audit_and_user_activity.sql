-- Super-admin audit trail + per-user sign-in activity.
--
-- admin_audit_logs: one row per successful mutating request made with a
-- super-admin token (written by the gateway through RecordAuditLog). The
-- payload column holds the request body with secrets stripped by the gateway.
-- Idempotent: columns/indexes are added through information_schema checks
-- (works on MySQL 8 and MariaDB). Rows older than 365 days are purged by the identity background job.

CREATE TABLE IF NOT EXISTS philandz.admin_audit_logs (
    id           VARCHAR(36)  COLLATE utf8mb4_unicode_ci NOT NULL PRIMARY KEY,
    actor_id     VARCHAR(36)  COLLATE utf8mb4_unicode_ci NOT NULL,
    actor_email  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    action       VARCHAR(64)  COLLATE utf8mb4_unicode_ci NOT NULL,
    method       VARCHAR(10)  COLLATE utf8mb4_unicode_ci NOT NULL,
    path         VARCHAR(512) COLLATE utf8mb4_unicode_ci NOT NULL,
    target_type  VARCHAR(32)  COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    target_id    VARCHAR(64)  COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    status_code  SMALLINT     NOT NULL DEFAULT 0,
    payload      MEDIUMTEXT   COLLATE utf8mb4_unicode_ci NULL,
    ip           VARCHAR(64)  COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    user_agent   VARCHAR(512) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    request_id   VARCHAR(64)  COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    created_at   TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_admin_audit_created (created_at),
    INDEX idx_admin_audit_target (target_type, target_id, created_at),
    INDEX idx_admin_audit_actor (actor_id, created_at),
    INDEX idx_admin_audit_action (action, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

DROP PROCEDURE IF EXISTS mig_add_col_if_missing;
DROP PROCEDURE IF EXISTS mig_add_idx_if_missing;

CREATE PROCEDURE mig_add_col_if_missing(
    IN p_table  VARCHAR(64),
    IN p_column VARCHAR(64),
    IN p_ddl    TEXT
)
BEGIN
    DECLARE v_exist INT DEFAULT 0;
    SELECT COUNT(*) INTO v_exist
    FROM information_schema.columns
    WHERE table_schema = 'philandz'
      AND table_name   = p_table
      AND column_name  = p_column;
    IF v_exist = 0 THEN
        SET @ddl = p_ddl;
        PREPARE stmt FROM @ddl;
        EXECUTE stmt;
        DEALLOCATE PREPARE stmt;
    END IF;
END;

CREATE PROCEDURE mig_add_idx_if_missing(
    IN p_table VARCHAR(64),
    IN p_index VARCHAR(64),
    IN p_ddl   TEXT
)
BEGIN
    DECLARE v_exist INT DEFAULT 0;
    SELECT COUNT(*) INTO v_exist
    FROM information_schema.statistics
    WHERE table_schema = 'philandz'
      AND table_name   = p_table
      AND index_name   = p_index;
    IF v_exist = 0 THEN
        SET @ddl = p_ddl;
        PREPARE stmt FROM @ddl;
        EXECUTE stmt;
        DEALLOCATE PREPARE stmt;
    END IF;
END;

CALL mig_add_col_if_missing('users', 'last_login_at',      'ALTER TABLE philandz.users ADD COLUMN last_login_at TIMESTAMP NULL');
CALL mig_add_col_if_missing('users', 'last_seen_at',       'ALTER TABLE philandz.users ADD COLUMN last_seen_at TIMESTAMP NULL');
CALL mig_add_col_if_missing('users', 'login_count',        'ALTER TABLE philandz.users ADD COLUMN login_count INT UNSIGNED NOT NULL DEFAULT 0');
CALL mig_add_col_if_missing('users', 'failed_login_count', 'ALTER TABLE philandz.users ADD COLUMN failed_login_count INT UNSIGNED NOT NULL DEFAULT 0');
-- Tokens issued before this instant are rejected (force sign-out). NULL = no cut-off.
CALL mig_add_col_if_missing('users', 'tokens_valid_after', 'ALTER TABLE philandz.users ADD COLUMN tokens_valid_after TIMESTAMP NULL');
CALL mig_add_idx_if_missing('users', 'idx_users_last_seen', 'CREATE INDEX idx_users_last_seen ON philandz.users (last_seen_at)');
CALL mig_add_idx_if_missing('users', 'idx_users_created_at', 'CREATE INDEX idx_users_created_at ON philandz.users (created_at)');

DROP PROCEDURE IF EXISTS mig_add_col_if_missing;
DROP PROCEDURE IF EXISTS mig_add_idx_if_missing;

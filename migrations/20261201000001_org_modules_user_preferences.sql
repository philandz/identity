-- Workspace modules and user preferences (ADR-0002, ADR-0005, plan 2026-12-01 M1).
-- Additive only. A missing org_modules row means the module's default
-- (finance on, everything else off); a missing user_preferences row means defaults.

CREATE TABLE IF NOT EXISTS org_modules (
    org_id      VARCHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    module_key  VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL,
    enabled     BOOLEAN     NOT NULL,
    updated_by  VARCHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    updated_at  BIGINT      NOT NULL,
    PRIMARY KEY (org_id, module_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_preferences (
    user_id         VARCHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL PRIMARY KEY,
    theme           VARCHAR(32) COLLATE utf8mb4_unicode_ci NOT NULL,
    color_mode      VARCHAR(16) COLLATE utf8mb4_unicode_ci NOT NULL,
    module_colors   BOOLEAN     NOT NULL,
    font_scale      VARCHAR(8)  COLLATE utf8mb4_unicode_ci NOT NULL,
    hidden_modules  VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    updated_at      BIGINT      NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

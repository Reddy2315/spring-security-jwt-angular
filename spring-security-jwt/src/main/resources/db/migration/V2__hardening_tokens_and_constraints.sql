-- Additive hardening migration: preserves all existing app_user and token rows.
-- Adds unique username constraint, hashed refresh token metadata, token families
-- for reuse detection, and expiration timestamps for cleanup.

CREATE UNIQUE INDEX IF NOT EXISTS uk_app_user_username ON app_user (username);

ALTER TABLE token ADD COLUMN IF NOT EXISTS token_hash VARCHAR(64);
ALTER TABLE token ADD COLUMN IF NOT EXISTS token_category VARCHAR(16) NOT NULL DEFAULT 'ACCESS';
ALTER TABLE token ADD COLUMN IF NOT EXISTS jti VARCHAR(64);
ALTER TABLE token ADD COLUMN IF NOT EXISTS family_id VARCHAR(64);
ALTER TABLE token ADD COLUMN IF NOT EXISTS issued_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE token ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE token ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE token ADD COLUMN IF NOT EXISTS replaced_by_id BIGINT;

CREATE INDEX IF NOT EXISTS idx_token_hash ON token (token_hash);
CREATE INDEX IF NOT EXISTS idx_token_jti ON token (jti);
CREATE INDEX IF NOT EXISTS idx_token_family_id ON token (family_id);
CREATE INDEX IF NOT EXISTS idx_token_user_id ON token (app_user_id);
CREATE INDEX IF NOT EXISTS idx_token_expires_at ON token (expires_at);

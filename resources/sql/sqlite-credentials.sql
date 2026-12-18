CREATE TABLE webauthn_credentials (
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    user_handle TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    algorithm INTEGER NOT NULL,
    sign_count INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    revision TEXT NOT NULL,
    attestation_type TEXT,
    aaguid TEXT,
    created_at INTEGER NOT NULL,
    backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
    backup_state INTEGER NOT NULL CHECK (backup_state IN (0, 1)),
    uv_initialized INTEGER NOT NULL CHECK (uv_initialized IN (0, 1)),
    PRIMARY KEY (tenant_id, rp_id, credential_id)
) WITHOUT ROWID;

CREATE INDEX webauthn_credentials_user_idx
    ON webauthn_credentials (tenant_id, rp_id, user_handle, credential_id);

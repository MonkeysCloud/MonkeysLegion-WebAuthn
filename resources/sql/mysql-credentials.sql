CREATE TABLE webauthn_credentials (
    tenant_id VARBINARY(255) NOT NULL,
    rp_id VARBINARY(253) NOT NULL,
    credential_id VARBINARY(1364) NOT NULL,
    user_handle VARBINARY(88) NOT NULL,
    public_key_pem MEDIUMBLOB NOT NULL,
    algorithm INT NOT NULL,
    sign_count INT UNSIGNED NOT NULL,
    revision BINARY(32) NOT NULL,
    attestation_type MEDIUMBLOB,
    aaguid MEDIUMBLOB,
    created_at BIGINT NOT NULL,
    backup_eligible TINYINT NOT NULL CHECK (backup_eligible IN (0, 1)),
    backup_state TINYINT NOT NULL CHECK (backup_state IN (0, 1)),
    uv_initialized TINYINT NOT NULL CHECK (uv_initialized IN (0, 1)),
    PRIMARY KEY (tenant_id, rp_id, credential_id),
    KEY webauthn_credentials_user_idx (tenant_id, rp_id, user_handle, credential_id)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

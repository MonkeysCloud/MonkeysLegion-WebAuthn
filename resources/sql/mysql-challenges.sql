CREATE TABLE webauthn_challenges (
    tenant_id VARBINARY(255) NOT NULL,
    rp_id VARBINARY(253) NOT NULL,
    context_id VARBINARY(255) NOT NULL,
    ceremony VARBINARY(14) NOT NULL CHECK (ceremony IN ('registration', 'authentication')),
    user_handle VARBINARY(64) NOT NULL,
    challenge_digest BINARY(64) NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, rp_id, context_id, ceremony, user_handle, challenge_digest),
    KEY webauthn_challenges_expiry_idx (tenant_id, rp_id, expires_at)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

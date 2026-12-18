CREATE TABLE webauthn_challenges (
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    context_id TEXT NOT NULL,
    ceremony TEXT NOT NULL CHECK (ceremony IN ('registration', 'authentication')),
    user_handle TEXT NOT NULL,
    challenge_digest TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, rp_id, context_id, ceremony, user_handle, challenge_digest)
) WITHOUT ROWID;

CREATE INDEX webauthn_challenges_expiry_idx ON webauthn_challenges (tenant_id, rp_id, expires_at);

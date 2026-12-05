-- Table tracking the lifecycle of single-use recovery (reset) tokens:
-- token (HMACed) - user (identity_id) - issued_at - state.
CREATE TABLE identity_recovery_token_states
(
    id CHAR(36) NOT NULL PRIMARY KEY,
    token VARCHAR(64) NOT NULL, -- HMACed value of the actual token
    identity_id CHAR(36) NOT NULL,
    state VARCHAR(16) NOT NULL DEFAULT 'issued',
    issued_at timestamp NOT NULL,
    expires_at timestamp NOT NULL,
    used_at timestamp NULL DEFAULT NULL,
    nid CHAR(36) NOT NULL,
    created_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT identity_recovery_token_states_identity_id_fk
        FOREIGN KEY (identity_id)
        REFERENCES identities (id)
        ON UPDATE RESTRICT ON DELETE CASCADE,
    CONSTRAINT identity_recovery_token_states_networks_id_fk
        FOREIGN KEY (nid)
        REFERENCES networks (id)
        ON UPDATE RESTRICT ON DELETE CASCADE
);

CREATE UNIQUE INDEX identity_recovery_token_states_nid_token_uq ON identity_recovery_token_states (nid, token);
CREATE INDEX identity_recovery_token_states_nid_identity_state_idx ON identity_recovery_token_states (nid, identity_id, state);

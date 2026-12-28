-- API keys kept in the database, next to the ones of the configuration file
-- (ADR-0018). They are not part of configuration revisions: rolling a
-- configuration back must never bring a revoked key back. Only the SHA-256 of
-- a secret is stored. The gateway holds all of this in memory and never
-- queries it to serve a request.
CREATE TABLE api_keys (
    id                 text PRIMARY KEY,
    team               text        NOT NULL DEFAULT '',
    application        text        NOT NULL DEFAULT '',
    allowed_models     text[]      NOT NULL,
    max_classification text        NOT NULL,
    created_at         timestamptz NOT NULL,
    created_by         text        NOT NULL
);

-- A key may hold several secrets at once: that is how one is rotated.
CREATE TABLE api_key_secrets (
    hash       text PRIMARY KEY,
    key_id     text        NOT NULL REFERENCES api_keys (id),
    created_at timestamptz NOT NULL,
    expires_at timestamptz
);
CREATE INDEX api_key_secrets_key_idx ON api_key_secrets (key_id);

-- Keys that are refused for good, by id, whether they are in api_keys or in the
-- configuration file. There is no reference to api_keys for that reason, and
-- nothing ever removes a row.
CREATE TABLE api_key_revocations (
    key_id     text PRIMARY KEY,
    revoked_at timestamptz NOT NULL,
    revoked_by text        NOT NULL
);

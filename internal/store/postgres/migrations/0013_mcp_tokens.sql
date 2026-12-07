-- Bearer tokens for `heimdall mcp --transport http`. Only the SHA-256 of a
-- token is kept (tokens are 256-bit random, so no slow hash is needed).
CREATE TABLE mcp_tokens (
    id           bigserial   PRIMARY KEY,
    name         text        NOT NULL UNIQUE,
    prefix       text        NOT NULL,
    hash         text        NOT NULL UNIQUE,
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz
);

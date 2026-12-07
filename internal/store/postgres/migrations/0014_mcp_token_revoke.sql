-- Revoked tokens stay listed for the record; DELETE removes them for good.
ALTER TABLE mcp_tokens
    ADD COLUMN revoked_at timestamptz,
    ADD COLUMN revoked_by text NOT NULL DEFAULT '';

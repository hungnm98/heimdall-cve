-- Notification channels added in the web UI (config-file notifiers are not
-- stored). The webhook URL is a sealed secret; deleting a channel deletes it.
CREATE TABLE notification_channels (
    id                  bigserial   PRIMARY KEY,
    name                text        NOT NULL UNIQUE,
    type                text        NOT NULL,
    secret_id           bigint      NOT NULL REFERENCES secrets (id) ON DELETE RESTRICT,
    webhook_fingerprint text        NOT NULL DEFAULT '',
    channel_label       text        NOT NULL DEFAULT '',
    events              text[]      NOT NULL DEFAULT '{}',
    enabled             boolean     NOT NULL DEFAULT true,
    created_by          text        NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);

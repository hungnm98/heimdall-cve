package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
	"github.com/jackc/pgx/v5"
)

// ---- notification channels ----

const channelCols = "id, name, type, secret_id, webhook_fingerprint, channel_label, events, enabled, created_by, created_at, updated_at"

func scanChannel(row pgx.Row) (*model.NotificationChannel, error) {
	var ch model.NotificationChannel
	var events []string
	if err := row.Scan(&ch.ID, &ch.Name, &ch.Type, &ch.SecretID, &ch.WebhookFingerprint, &ch.ChannelLabel,
		&events, &ch.Enabled, &ch.CreatedBy, &ch.CreatedAt, &ch.UpdatedAt); err != nil {
		return nil, err
	}
	for _, e := range events {
		ch.Events = append(ch.Events, model.EventType(e))
	}
	return &ch, nil
}

func (s *Store) ListNotificationChannels(ctx context.Context) ([]model.NotificationChannel, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+channelCols+" FROM notification_channels ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.NotificationChannel
	for rows.Next() {
		ch, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ch)
	}
	return out, rows.Err()
}

func (s *Store) GetNotificationChannel(ctx context.Context, id int64) (*model.NotificationChannel, error) {
	ch, err := scanChannel(s.pool.QueryRow(ctx, "SELECT "+channelCols+" FROM notification_channels WHERE id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("notification channel", id)
	}
	return ch, err
}

func (s *Store) SaveNotificationChannel(ctx context.Context, ch *model.NotificationChannel) error {
	events := make([]string, 0, len(ch.Events))
	for _, e := range ch.Events {
		events = append(events, string(e))
	}
	var err error
	if ch.ID == 0 {
		err = s.pool.QueryRow(ctx, `INSERT INTO notification_channels (name, type, secret_id, webhook_fingerprint,
			channel_label, events, enabled, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, created_at, updated_at`,
			ch.Name, ch.Type, ch.SecretID, ch.WebhookFingerprint, ch.ChannelLabel, events, ch.Enabled, ch.CreatedBy,
		).Scan(&ch.ID, &ch.CreatedAt, &ch.UpdatedAt)
	} else {
		err = s.pool.QueryRow(ctx, `UPDATE notification_channels SET name = $2, type = $3, secret_id = $4,
			webhook_fingerprint = $5, channel_label = $6, events = $7, enabled = $8, updated_at = now()
			WHERE id = $1 RETURNING created_by, created_at, updated_at`,
			ch.ID, ch.Name, ch.Type, ch.SecretID, ch.WebhookFingerprint, ch.ChannelLabel, events, ch.Enabled,
		).Scan(&ch.CreatedBy, &ch.CreatedAt, &ch.UpdatedAt)
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return notFound("notification channel", ch.ID)
	case pgCode(err) == codeUniqueViolation:
		return fmt.Errorf("notification channel %q: %w", ch.Name, store.ErrConflict)
	case pgCode(err) == codeFKViolation:
		return fmt.Errorf("notification channel %q: unknown secret: %w", ch.Name, store.ErrConflict)
	}
	return err
}

// DeleteNotificationChannel removes the channel and its sealed webhook URL in
// one transaction.
func (s *Store) DeleteNotificationChannel(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var secretID int64
		err := tx.QueryRow(ctx, "DELETE FROM notification_channels WHERE id = $1 RETURNING secret_id", id).Scan(&secretID)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("notification channel", id)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM secrets WHERE id = $1", secretID)
		return err
	})
}

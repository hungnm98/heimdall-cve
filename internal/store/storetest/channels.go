package storetest

import (
	"context"
	"slices"
	"testing"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/secret"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

func testChannels(t *testing.T, c store.Catalog) {
	ctx := context.Background()
	newSecret := func() int64 {
		r := &store.SecretRecord{Kind: "webhook_url", Fingerprint: "fp",
			Sealed: secret.Sealed{KEKID: "k1", WrappedDEK: []byte{1}, Ciphertext: []byte{2}}}
		must(t, c.SaveSecret(ctx, r))
		return r.ID
	}
	sec := newSecret()
	a := &model.NotificationChannel{Name: "security", Type: "slack-webhook", SecretID: sec, WebhookFingerprint: "fp",
		ChannelLabel: "#security", Events: []model.EventType{model.EventScanSummary, model.EventFindingNew},
		Enabled: true, CreatedBy: "alice"}
	must(t, c.SaveNotificationChannel(ctx, a))
	if a.ID == 0 || a.CreatedAt.IsZero() || a.UpdatedAt.IsZero() {
		t.Fatalf("SaveNotificationChannel must set ID, CreatedAt and UpdatedAt: %+v", a)
	}
	b := &model.NotificationChannel{Name: "alerts", Type: "slack-webhook", SecretID: newSecret(), CreatedBy: "bob"}
	must(t, c.SaveNotificationChannel(ctx, b))

	wantErr(t, "duplicate name", c.SaveNotificationChannel(ctx, &model.NotificationChannel{
		Name: "security", Type: "slack-webhook", SecretID: newSecret()}), store.ErrConflict)
	wantErr(t, "unknown secret", c.SaveNotificationChannel(ctx, &model.NotificationChannel{
		Name: "x", Type: "slack-webhook", SecretID: 999999}), store.ErrConflict)

	l, err := c.ListNotificationChannels(ctx)
	must(t, err)
	if len(l) != 2 || l[0].Name != "alerts" || l[1].Name != "security" {
		t.Fatalf("ListNotificationChannels by name: %+v", l)
	}
	got, err := c.GetNotificationChannel(ctx, a.ID)
	must(t, err)
	if got.Name != "security" || got.SecretID != sec || got.WebhookFingerprint != "fp" || got.ChannelLabel != "#security" ||
		!slices.Equal(got.Events, a.Events) || !got.Enabled || got.CreatedBy != "alice" {
		t.Fatalf("GetNotificationChannel: %+v", got)
	}
	if got, _ := c.GetNotificationChannel(ctx, b.ID); len(got.Events) != 0 || got.Enabled {
		t.Fatalf("no events, disabled: %+v", got)
	}

	created := a.CreatedAt
	a.Name, a.Events, a.Enabled, a.CreatedBy = "sec", nil, false, "mallory"
	must(t, c.SaveNotificationChannel(ctx, a))
	got, err = c.GetNotificationChannel(ctx, a.ID)
	must(t, err)
	if got.Name != "sec" || len(got.Events) != 0 || got.Enabled || got.CreatedBy != "alice" || !got.CreatedAt.Equal(created) {
		t.Fatalf("update: %+v", got)
	}
	a.Name = "alerts"
	wantErr(t, "rename onto another", c.SaveNotificationChannel(ctx, a), store.ErrConflict)
	a.Name = "sec"
	wantErr(t, "update missing", c.SaveNotificationChannel(ctx, &model.NotificationChannel{
		ID: 999999, Name: "y", Type: "slack-webhook", SecretID: sec}), store.ErrNotFound)

	must(t, c.DeleteNotificationChannel(ctx, a.ID))
	_, err = c.GetNotificationChannel(ctx, a.ID)
	wantErr(t, "get deleted", err, store.ErrNotFound)
	_, err = c.GetSecret(ctx, sec)
	wantErr(t, "secret of the deleted channel", err, store.ErrNotFound)
	wantErr(t, "delete missing", c.DeleteNotificationChannel(ctx, a.ID), store.ErrNotFound)
	if l, _ := c.ListNotificationChannels(ctx); len(l) != 1 || l[0].Name != "alerts" {
		t.Fatalf("list after delete: %+v", l)
	}
}

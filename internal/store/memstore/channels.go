package memstore

import (
	"context"
	"fmt"
	"slices"
	"sort"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

// ---- notification channels ----

func cloneChannel(ch model.NotificationChannel) model.NotificationChannel {
	ch.Events = slices.Clone(ch.Events)
	return ch
}

func (s *Store) ListNotificationChannels(context.Context) ([]model.NotificationChannel, error) {
	c := &s.cat
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	out := make([]model.NotificationChannel, 0, len(c.channels))
	for _, ch := range c.channels {
		out = append(out, cloneChannel(ch))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetNotificationChannel(_ context.Context, id int64) (*model.NotificationChannel, error) {
	c := &s.cat
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	ch, ok := c.channels[id]
	if !ok {
		return nil, notFound("notification channel", id)
	}
	ch = cloneChannel(ch)
	return &ch, nil
}

func (s *Store) SaveNotificationChannel(_ context.Context, ch *model.NotificationChannel) error {
	c := &s.cat
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	for id, o := range c.channels {
		if o.Name == ch.Name && id != ch.ID {
			return fmt.Errorf("notification channel %q: %w", ch.Name, store.ErrConflict)
		}
	}
	if _, ok := c.secrets[ch.SecretID]; !ok { // FOREIGN KEY in postgres
		return fmt.Errorf("notification channel %q: unknown secret: %w", ch.Name, store.ErrConflict)
	}
	now := c.now()
	if ch.ID == 0 {
		ch.ID, ch.CreatedAt = c.next(), now
	} else if old, ok := c.channels[ch.ID]; ok {
		ch.CreatedAt, ch.CreatedBy = old.CreatedAt, old.CreatedBy
	} else {
		return notFound("notification channel", ch.ID)
	}
	ch.UpdatedAt = now
	c.channels[ch.ID] = cloneChannel(*ch)
	return nil
}

func (s *Store) DeleteNotificationChannel(_ context.Context, id int64) error {
	c := &s.cat
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	ch, ok := c.channels[id]
	if !ok {
		return notFound("notification channel", id)
	}
	delete(c.channels, id)
	delete(c.secrets, ch.SecretID)
	return nil
}

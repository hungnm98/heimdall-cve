package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/cache"
	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/notify"
	"github.com/hungnm98/heimdall-cve/internal/plugin"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

// ChannelNotifierName is the Name() of the ChannelNotifier. It is reserved:
// no channel or config notifier may use it.
const ChannelNotifierName = "notification-channels"

// channelsCacheTTL bounds how long another process (worker, scan) keeps
// delivering to a channel changed in the web UI; writes in the same process
// invalidate the cache at once.
const channelsCacheTTL = 30 * time.Second

// ChannelNotifier delivers events to the notification channels managed in
// the web UI: each enabled channel subscribed to the event gets it through
// its notifier plugin (slack-webhook), whose webhook URL is resolved from the
// encrypted secret store on every delivery. Put it in Deps.Notifiers (and the
// scan pipeline's notifiers) next to the config notifiers; System.Notifiers
// lists only the latter.
type ChannelNotifier struct {
	cat    store.Catalog
	deps   plugin.Deps
	uiBase string
	list   *cache.L1[struct{}, []model.NotificationChannel] // enabled channels
	built  *cache.L1[builtKey, notify.Notifier]
}

// builtKey identifies one version of a channel: an update gets a new key.
type builtKey struct {
	id      int64
	updated int64
}

// NewChannelNotifier returns the notifier for the channels in cat. deps
// provides the HTTP client and the secret resolver (it must resolve ID refs);
// uiBaseURL is the web UI linked from messages (cfg.Server.PublicURL).
func NewChannelNotifier(cat store.Catalog, deps plugin.Deps, uiBaseURL string) *ChannelNotifier {
	return &ChannelNotifier{
		cat: cat, deps: deps, uiBase: strings.TrimSuffix(uiBaseURL, "/"),
		list:  cache.New[struct{}, []model.NotificationChannel](1, channelsCacheTTL),
		built: cache.New[builtKey, notify.Notifier](256, time.Hour),
	}
}

// Name implements notify.Notifier.
func (n *ChannelNotifier) Name() string { return ChannelNotifierName }

// Notify sends ev to every enabled channel that wants it and returns every
// delivery failure. No channel is not an error.
func (n *ChannelNotifier) Notify(ctx context.Context, ev model.NotificationEvent) error {
	targets, err := n.notifiers(ctx, ev.Type)
	errs := []error{err}
	for _, t := range targets {
		if err := t.Notify(ctx, ev); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// Invalidate drops the cached channel list (after a write in this process).
func (n *ChannelNotifier) Invalidate() { n.list.Purge() }

// notifiers returns one notifier per enabled channel that wants t, named
// after the channel. Channels that fail to build are reported in the error
// while the others are still returned.
func (n *ChannelNotifier) notifiers(ctx context.Context, t model.EventType) ([]notify.Notifier, error) {
	chs, ok := n.list.Get(struct{}{})
	if !ok {
		all, err := n.cat.ListNotificationChannels(ctx)
		if err != nil {
			return nil, fmt.Errorf("list notification channels: %w", err)
		}
		chs = make([]model.NotificationChannel, 0, len(all))
		for _, ch := range all {
			if ch.Enabled {
				chs = append(chs, ch)
			}
		}
		n.list.Set(struct{}{}, chs)
	}
	var out []notify.Notifier
	var errs []error
	for _, ch := range chs {
		if !ch.Wants(t) {
			continue
		}
		x, err := n.build(ch)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", ch.Name, err))
			continue
		}
		out = append(out, x)
	}
	return out, errors.Join(errs...)
}

// build returns the notifier of ch (enabled or not), named after it.
func (n *ChannelNotifier) build(ch model.NotificationChannel) (notify.Notifier, error) {
	k := builtKey{ch.ID, ch.UpdatedAt.UnixNano()}
	if x, ok := n.built.Get(k); ok {
		return x, nil
	}
	f, err := notify.Registry.Get(ch.Type)
	if err != nil {
		return nil, err
	}
	x, err := f(plugin.Config{
		"webhook_ref":   itoa(ch.SecretID),
		"channel_label": ch.ChannelLabel,
		"ui_base_url":   n.uiBase,
	}, n.deps)
	if err != nil {
		return nil, err
	}
	named := namedNotifier{Notifier: x, name: ch.Name}
	n.built.Set(k, named)
	return named, nil
}

// namedNotifier reports a channel's name instead of its plugin's.
type namedNotifier struct {
	notify.Notifier
	name string
}

func (n namedNotifier) Name() string { return n.name }

// channelNotifierIn returns the ChannelNotifier in ns, if any.
func channelNotifierIn(ns []notify.Notifier) *ChannelNotifier {
	for _, n := range ns {
		if c, ok := n.(*ChannelNotifier); ok {
			return c
		}
	}
	return nil
}

// configNotifiers returns ns without the ChannelNotifier.
func configNotifiers(ns []notify.Notifier) []notify.Notifier {
	out := make([]notify.Notifier, 0, len(ns))
	for _, n := range ns {
		if _, ok := n.(*ChannelNotifier); !ok {
			out = append(out, n)
		}
	}
	return out
}

// expandNotifiers replaces the ChannelNotifier in ns with one notifier per
// enabled channel that wants t, so callers can count and name deliveries.
func expandNotifiers(ctx context.Context, ns []notify.Notifier, t model.EventType) ([]notify.Notifier, error) {
	out := configNotifiers(ns)
	c := channelNotifierIn(ns)
	if c == nil {
		return out, nil
	}
	chs, err := c.notifiers(ctx, t)
	return append(out, chs...), err
}

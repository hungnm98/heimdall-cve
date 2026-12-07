package service

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/hungnm98/heimdall-cve/internal/httpx"
	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/plugin"
)

var channelNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const (
	channelTypeSlack   = "slack-webhook"
	webhookSecretKind  = "webhook_url"
	maxChannelLabelLen = 80
)

// slackWebhookHosts are the hosts Slack Incoming Webhooks are served from.
var slackWebhookHosts = map[string]bool{"hooks.slack.com": true, "hooks.slack-gov.com": true}

// channelsSvc manages UI notification channels. Writes invalidate the
// ChannelNotifier's cache so deliveries in this process see them at once.
type channelsSvc struct {
	*base
	notifier *ChannelNotifier
}

// newChannels uses the ChannelNotifier in d.Notifiers. Without one (no
// delivery wired, e.g. no master key) it builds one for Test only.
func newChannels(b *base) *channelsSvc {
	n := channelNotifierIn(b.d.Notifiers)
	if n == nil {
		uiBase := ""
		if b.d.Config != nil {
			uiBase = b.d.Config.Server.PublicURL
		}
		n = NewChannelNotifier(b.d.Catalog, plugin.Deps{
			Logger: b.d.Logger, HTTP: httpx.New(httpx.Options{Logger: b.d.Logger}),
			Secrets: NewSecretResolver(b.d.Catalog, b.d.Keys),
		}, uiBase)
	}
	return &channelsSvc{base: b, notifier: n}
}

func (s *channelsSvc) List(ctx context.Context) ([]model.NotificationChannel, error) {
	return s.d.Catalog.ListNotificationChannels(ctx)
}

func (s *channelsSvc) Create(ctx context.Context, actor Actor, in NotificationChannelInput) (*model.NotificationChannel, error) {
	if err := s.requireKeys(); err != nil {
		return nil, err
	}
	in, err := s.validate(in, true)
	if err != nil {
		return nil, err
	}
	rec, err := s.secrets().seal(ctx, nil, webhookSecretKind, in.WebhookURL)
	if err != nil {
		return nil, err
	}
	ch := &model.NotificationChannel{
		Name: in.Name, Type: in.Type, SecretID: rec.ID, WebhookFingerprint: rec.Fingerprint,
		ChannelLabel: in.ChannelLabel, Events: in.Events, Enabled: in.Enabled, CreatedBy: actorName(actor),
	}
	if err := s.d.Catalog.SaveNotificationChannel(ctx, ch); err != nil {
		s.secrets().dropSecret(ctx, rec.ID)
		return nil, err
	}
	s.notifier.Invalidate()
	s.audit(ctx, actor, "notification_channel.create", "notification_channel", itoa(ch.ID), channelDetails(ch))
	return ch, nil
}

func (s *channelsSvc) Update(ctx context.Context, actor Actor, id int64, in NotificationChannelInput) (*model.NotificationChannel, error) {
	if err := s.requireKeys(); err != nil {
		return nil, err
	}
	ch, err := s.d.Catalog.GetNotificationChannel(ctx, id)
	if err != nil {
		return nil, err
	}
	if in, err = s.validate(in, false); err != nil {
		return nil, err
	}
	oldName := ch.Name
	ch.Name, ch.Type, ch.ChannelLabel, ch.Events, ch.Enabled = in.Name, in.Type, in.ChannelLabel, in.Events, in.Enabled
	if in.WebhookURL != "" {
		// Replace the value under the same secret record (stable AAD).
		rec, err := s.secrets().seal(ctx, &ch.SecretID, webhookSecretKind, in.WebhookURL)
		if err != nil {
			return nil, err
		}
		ch.WebhookFingerprint = rec.Fingerprint
	}
	if err := s.d.Catalog.SaveNotificationChannel(ctx, ch); err != nil {
		return nil, err
	}
	s.notifier.Invalidate()
	d := channelDetails(ch)
	d["webhook_changed"] = in.WebhookURL != ""
	if oldName != ch.Name {
		d["renamed_from"] = oldName
	}
	s.audit(ctx, actor, "notification_channel.update", "notification_channel", itoa(ch.ID), d)
	return ch, nil
}

func (s *channelsSvc) Delete(ctx context.Context, actor Actor, id int64) error {
	ch, err := s.d.Catalog.GetNotificationChannel(ctx, id)
	if err != nil {
		return err
	}
	if err := s.d.Catalog.DeleteNotificationChannel(ctx, id); err != nil {
		return err
	}
	s.notifier.Invalidate()
	s.audit(ctx, actor, "notification_channel.delete", "notification_channel", itoa(id), channelDetails(ch))
	return nil
}

func (s *channelsSvc) Test(ctx context.Context, actor Actor, id int64) error {
	ch, err := s.d.Catalog.GetNotificationChannel(ctx, id)
	if err != nil {
		return err
	}
	n, err := s.notifier.build(*ch)
	if err == nil {
		err = n.Notify(ctx, model.NotificationEvent{
			Type:  model.EventScanSummary,
			Title: "Heimdall test message",
			Body:  "This is a test notification sent from Heimdall by " + actorName(actor) + ".",
		})
	}
	d := channelDetails(ch)
	d["ok"] = err == nil
	s.audit(ctx, actor, "notification_channel.test", "notification_channel", itoa(id), d)
	if err != nil {
		return &UpstreamError{Err: err}
	}
	return nil
}

func (s *channelsSvc) requireKeys() error {
	if s.d.Keys == nil {
		return fmt.Errorf("notification channels need a master key (secrets.master_key_env): %w", ErrUnavailable)
	}
	return nil
}

// secrets seals and drops secrets exactly as auth profiles do (SecretAAD).
func (s *channelsSvc) secrets() *authProfilesSvc { return &authProfilesSvc{s.base} }

// validate checks in and returns it normalised (trimmed, events de-duplicated).
func (s *channelsSvc) validate(in NotificationChannelInput, create bool) (NotificationChannelInput, error) {
	in.Name, in.WebhookURL, in.ChannelLabel = strings.TrimSpace(in.Name), strings.TrimSpace(in.WebhookURL), strings.TrimSpace(in.ChannelLabel)
	fe := fieldErrors{}
	if !channelNamePattern.MatchString(in.Name) {
		fe.add("name", "must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
	}
	if in.Type != channelTypeSlack {
		fe.add("type", "must be "+channelTypeSlack)
	}
	switch {
	case in.WebhookURL == "" && create:
		fe.add("webhook_url", "is required")
	case in.WebhookURL != "" && !isSlackWebhook(in.WebhookURL):
		fe.add("webhook_url", "must be a Slack Incoming Webhook URL (https://hooks.slack.com/...)")
	}
	if utf8.RuneCountInString(in.ChannelLabel) > maxChannelLabelLen {
		fe.add("channel_label", fmt.Sprintf("at most %d characters", maxChannelLabelLen))
	}
	var events []model.EventType
	for _, e := range in.Events {
		if !slices.Contains(model.EventTypes, e) {
			fe.add("events", fmt.Sprintf("unknown event %q", e))
			continue
		}
		if !slices.Contains(events, e) {
			events = append(events, e)
		}
	}
	in.Events = events
	if err := fe.err(); err != nil {
		return in, err
	}
	if s.configNotifierName(in.Name) {
		return in, fmt.Errorf("notifier %q is defined in the config file: %w", in.Name, ErrConflict)
	}
	return in, nil
}

// configNotifierName reports whether name is taken by a config-file notifier
// (or by the ChannelNotifier itself).
func (s *channelsSvc) configNotifierName(name string) bool {
	if name == ChannelNotifierName {
		return true
	}
	if s.d.Config != nil {
		if _, ok := s.d.Config.Notify[name]; ok {
			return true
		}
	}
	for _, n := range configNotifiers(s.d.Notifiers) {
		if n.Name() == name {
			return true
		}
	}
	return false
}

func isSlackWebhook(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil && slackWebhookHosts[u.Host] && len(u.Path) > 1
}

// channelDetails is the audit view of a channel: never the webhook URL.
func channelDetails(ch *model.NotificationChannel) map[string]any {
	events := make([]string, 0, len(ch.Events))
	for _, e := range ch.Events {
		events = append(events, string(e))
	}
	return map[string]any{
		"name": ch.Name, "type": ch.Type, "events": events, "enabled": ch.Enabled,
		"fingerprint": ch.WebhookFingerprint,
	}
}

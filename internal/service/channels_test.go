package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hungnm98/heimdall-cve/internal/config"
	"github.com/hungnm98/heimdall-cve/internal/httpx"
	"github.com/hungnm98/heimdall-cve/internal/jobs/inline"
	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/notify"
	_ "github.com/hungnm98/heimdall-cve/internal/notify/slackwebhook" // registers slack-webhook
	"github.com/hungnm98/heimdall-cve/internal/plugin"
	"github.com/hungnm98/heimdall-cve/internal/secret"
	"github.com/hungnm98/heimdall-cve/internal/service"
	"github.com/hungnm98/heimdall-cve/internal/store/memstore"
)

// hookServer stands in for hooks.slack.com: it records the path of every
// delivery and fails paths ending in /fail.
type hookServer struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
}

func newHookServer(t *testing.T) *hookServer {
	t.Helper()
	h := &hookServer{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if strings.HasSuffix(r.URL.Path, "/fail") {
			http.Error(w, "no_service", http.StatusNotFound)
			return
		}
		h.mu.Lock()
		h.paths = append(h.paths, r.URL.Path)
		h.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *hookServer) take() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.paths
	h.paths = nil
	return out
}

// toServer routes every request (hooks.slack.com) to a local server.
type toServer struct{ u *url.URL }

func (rt toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host, r.Host = rt.u.Scheme, rt.u.Host, ""
	return http.DefaultTransport.RoundTrip(r)
}

type channelEnv struct {
	st   *memstore.Store
	cfg  *config.Config
	cn   *service.ChannelNotifier
	svc  *service.Services
	hook *hookServer
}

// newChannelEnv wires services with the ChannelNotifier (and extra config
// notifiers) as the app does. keys nil = no master key.
func newChannelEnv(t *testing.T, keys *secret.KeyRing, extra ...notify.Notifier) *channelEnv {
	t.Helper()
	ib, err := inline.New(plugin.Config{}, plugin.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	e := &channelEnv{st: memstore.New(), hook: newHookServer(t), cfg: &config.Config{
		Notify: map[string]config.Plugin{"ops": {}},
		MCP:    config.MCPConfig{AllowNotify: true},
	}}
	u, _ := url.Parse(e.hook.URL)
	e.cn = service.NewChannelNotifier(e.st, plugin.Deps{
		HTTP:    httpx.New(httpx.Options{Transport: toServer{u}}),
		Secrets: secret.Chain{Store: service.NewSecretResolver(e.st, keys)},
	}, "https://heimdall.example/")
	e.svc = service.New(service.Deps{
		Config: e.cfg, Store: e.st, Jobs: ib, Keys: keys,
		Notifiers: append(extra, e.cn),
	})
	return e
}

func hookURL(path string) string { return "https://hooks.slack.com/services/T0/B0/" + path }

func TestChannelsCRUD(t *testing.T) {
	ctx := context.Background()
	keys := newKeyRing(t)
	e := newChannelEnv(t, keys, namedNotifier("pager"))
	in := service.NotificationChannelInput{Name: "security", Type: "slack-webhook", WebhookURL: hookURL("one"),
		ChannelLabel: "#security", Events: []model.EventType{model.EventFindingNew, model.EventFindingNew}, Enabled: true}
	ch, err := e.svc.Channels.Create(ctx, "alice", in)
	if err != nil {
		t.Fatal(err)
	}
	if ch.ID == 0 || ch.SecretID == 0 || ch.CreatedBy != "alice" || len(ch.Events) != 1 ||
		ch.WebhookFingerprint != secret.Fingerprint(hookURL("one")) {
		t.Fatalf("created: %+v", ch)
	}
	got, err := service.NewSecretResolver(e.st, keys).Resolve(ctx, secret.Ref{ID: strconv.FormatInt(ch.SecretID, 10)})
	if err != nil || got != hookURL("one") {
		t.Fatalf("sealed webhook URL = %q, %v", got, err)
	}

	for name, bad := range map[string]service.NotificationChannelInput{
		"name":          {Name: "-x", Type: "slack-webhook", WebhookURL: hookURL("a")},
		"type":          {Name: "x", Type: "teams", WebhookURL: hookURL("a")},
		"webhook_url":   {Name: "x", Type: "slack-webhook", WebhookURL: "https://hooks.slack.com.evil.io/services/a"},
		"channel_label": {Name: "x", Type: "slack-webhook", WebhookURL: hookURL("a"), ChannelLabel: strings.Repeat("é", 81)},
		"events":        {Name: "x", Type: "slack-webhook", WebhookURL: hookURL("a"), Events: []model.EventType{"nope"}},
	} {
		_, err := e.svc.Channels.Create(ctx, "alice", bad)
		if _, ok := fieldsOf(t, err)[name]; !ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{Name: "x", Type: "slack-webhook"}); fieldsOf(t, err)["webhook_url"] == "" {
		t.Fatalf("webhook_url required on create: %v", err)
	}
	if _, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{
		Name: "gov", Type: "slack-webhook", WebhookURL: "https://hooks.slack-gov.com/services/T/B/x"}); err != nil {
		t.Fatalf("slack-gov webhook: %v", err)
	}
	for _, name := range []string{"security", "ops", "pager", service.ChannelNotifierName} {
		if _, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{Name: name, Type: "slack-webhook", WebhookURL: hookURL("a")}); !errors.Is(err, service.ErrConflict) {
			t.Errorf("name %q: err = %v, want conflict", name, err)
		}
	}
	if ss, _ := e.st.ListSecrets(ctx); len(ss) != 2 {
		t.Fatalf("failed creates must not leave secrets: %d", len(ss))
	}

	// Update keeps the URL unless a new one is given, then rotates it in place.
	up, err := e.svc.Channels.Update(ctx, "bob", ch.ID, service.NotificationChannelInput{Name: "sec", Type: "slack-webhook"})
	if err != nil || up.Name != "sec" || up.Enabled || up.WebhookFingerprint != ch.WebhookFingerprint || up.CreatedBy != "alice" {
		t.Fatalf("update: %+v %v", up, err)
	}
	up, err = e.svc.Channels.Update(ctx, "bob", ch.ID, service.NotificationChannelInput{Name: "sec", Type: "slack-webhook", WebhookURL: hookURL("two")})
	if err != nil || up.SecretID != ch.SecretID || up.WebhookFingerprint != secret.Fingerprint(hookURL("two")) {
		t.Fatalf("rotate: %+v %v", up, err)
	}
	if _, err := e.svc.Channels.Update(ctx, "bob", 999, service.NotificationChannelInput{Name: "y", Type: "slack-webhook"}); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}

	if err := e.svc.Channels.Delete(ctx, "bob", ch.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.GetSecret(ctx, ch.SecretID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("secret must be deleted with the channel: %v", err)
	}
	if err := e.svc.Channels.Delete(ctx, "bob", ch.ID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}

	// The audit names the channel but never holds the URL.
	es, _ := e.st.ListAudit(ctx, 0, 0)
	b, _ := json.Marshal(es)
	if strings.Contains(string(b), "hooks.slack") || strings.Contains(string(b), "/services/") {
		t.Fatalf("audit leaks the webhook URL: %s", b)
	}
	want := map[string]bool{"notification_channel.create": true, "notification_channel.update": true, "notification_channel.delete": true}
	for _, a := range auditActions(t, e.st) {
		delete(want, a)
	}
	if len(want) > 0 {
		t.Fatalf("missing audit actions %v", want)
	}

	// /notifiers lists config notifiers only.
	ns, _ := e.svc.System.Notifiers(ctx)
	if len(ns) != 1 || ns[0].Name != "pager" {
		t.Fatalf("System.Notifiers: %+v", ns)
	}
	if err := e.svc.System.TestNotifier(ctx, "alice", service.ChannelNotifierName); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("TestNotifier on the channel notifier: %v", err)
	}
}

func TestChannelsNeedKeys(t *testing.T) {
	ctx := context.Background()
	e := newChannelEnv(t, nil)
	if _, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{Name: "x", Type: "slack-webhook", WebhookURL: hookURL("a")}); !errors.Is(err, service.ErrUnavailable) {
		t.Fatalf("create without keys: %v", err)
	}
	if _, err := e.svc.Channels.Update(ctx, "alice", 1, service.NotificationChannelInput{Name: "x", Type: "slack-webhook"}); !errors.Is(err, service.ErrUnavailable) {
		t.Fatalf("update without keys: %v", err)
	}
	if l, err := e.svc.Channels.List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("list without keys: %v %v", l, err)
	}
}

func TestChannelDelivery(t *testing.T) {
	ctx := context.Background()
	e := newChannelEnv(t, newKeyRing(t))
	create := func(name, path string, enabled bool, events ...model.EventType) *model.NotificationChannel {
		t.Helper()
		ch, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{
			Name: name, Type: "slack-webhook", WebhookURL: hookURL(path), Events: events, Enabled: enabled})
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}
	all := create("all", "all", true)
	create("findings", "findings", true, model.EventFindingNew)
	off := create("off", "off", false)

	summary := model.NotificationEvent{Type: model.EventScanSummary, Title: "scan"}
	if err := e.cn.Notify(ctx, summary); err != nil {
		t.Fatal(err)
	}
	if got := e.hook.take(); len(got) != 1 || got[0] != "/services/T0/B0/all" {
		t.Fatalf("scan.summary went to %v, want the all channel only", got)
	}
	if err := e.cn.Notify(ctx, model.NotificationEvent{Type: model.EventFindingNew, Title: "new"}); err != nil {
		t.Fatal(err)
	}
	if got := e.hook.take(); len(got) != 2 {
		t.Fatalf("finding.new went to %v, want all + findings", got)
	}

	// Writes in this process are seen at once (cache invalidated).
	if _, err := e.svc.Channels.Update(ctx, "alice", all.ID, service.NotificationChannelInput{Name: "all", Type: "slack-webhook"}); err != nil {
		t.Fatal(err)
	}
	create("broken", "fail", true)
	err := e.cn.Notify(ctx, summary)
	if err == nil || !strings.Contains(err.Error(), "broken") || strings.Contains(err.Error(), "/services/") {
		t.Fatalf("failing channel: err = %v, want it named without the URL", err)
	}
	if got := e.hook.take(); len(got) != 0 {
		t.Fatalf("disabled channel got %v", got)
	}

	// Test delivers even to a disabled channel; failures are upstream errors.
	if err := e.svc.Channels.Test(ctx, "alice", off.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.hook.take(); len(got) != 1 || got[0] != "/services/T0/B0/off" {
		t.Fatalf("test went to %v", got)
	}
	chs, _ := e.svc.Channels.List(ctx)
	var broken int64
	for _, ch := range chs {
		if ch.Name == "broken" {
			broken = ch.ID
		}
	}
	var ue *service.UpstreamError
	if err := e.svc.Channels.Test(ctx, "alice", broken); !errors.As(err, &ue) {
		t.Fatalf("test of a failing channel: %v", err)
	}
	if err := e.svc.Channels.Test(ctx, "alice", 999); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("test missing: %v", err)
	}
}

// Agent messages reach UI channels; with none subscribed and no config
// notifier, notify_user is unavailable.
func TestMessengerUsesChannels(t *testing.T) {
	ctx := context.Background()
	e := newChannelEnv(t, newKeyRing(t))
	msg := service.MessageInput{Title: "hello", Body: "from the agent"}
	if _, err := e.svc.Messenger.NotifyUser(ctx, "agent", msg); !errors.Is(err, service.ErrUnavailable) {
		t.Fatalf("no channel: err = %v, want unavailable", err)
	}
	if _, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{Name: "scans", Type: "slack-webhook",
		WebhookURL: hookURL("scans"), Events: []model.EventType{model.EventScanSummary}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Messenger.NotifyUser(ctx, "agent", msg); !errors.Is(err, service.ErrUnavailable) {
		t.Fatalf("no channel for agent.message: err = %v, want unavailable", err)
	}
	if _, err := e.svc.Channels.Create(ctx, "alice", service.NotificationChannelInput{Name: "agents", Type: "slack-webhook",
		WebhookURL: hookURL("agents"), Events: []model.EventType{model.EventAgentMessage}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	sent, err := e.svc.Messenger.NotifyUser(ctx, "agent", msg)
	if err != nil || !sent {
		t.Fatalf("NotifyUser = %v, %v", sent, err)
	}
	if got := e.hook.take(); len(got) != 1 || got[0] != "/services/T0/B0/agents" {
		t.Fatalf("agent message went to %v", got)
	}
}

type namedNotifier string

func (n namedNotifier) Name() string                                          { return string(n) }
func (n namedNotifier) Notify(context.Context, model.NotificationEvent) error { return nil }

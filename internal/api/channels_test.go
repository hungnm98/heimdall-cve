package api_test

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hungnm98/heimdall-cve/internal/api"
	"github.com/hungnm98/heimdall-cve/internal/httpx"
	"github.com/hungnm98/heimdall-cve/internal/jobs/inline"
	"github.com/hungnm98/heimdall-cve/internal/notify"
	_ "github.com/hungnm98/heimdall-cve/internal/notify/slackwebhook" // registers slack-webhook
	"github.com/hungnm98/heimdall-cve/internal/plugin"
	"github.com/hungnm98/heimdall-cve/internal/secret"
	"github.com/hungnm98/heimdall-cve/internal/service"
	"github.com/hungnm98/heimdall-cve/internal/store/memstore"
)

const channelsPath = "/api/v1/notification-channels"

// exerciseChannels calls every /notification-channels response documented in
// api/openapi.yaml (TestOpenAPIContract checks the coverage right after).
func exerciseChannels(t *testing.T, f *fixture) {
	t.Helper()
	c := f.c
	const hook = "https://hooks.slack.com/services/T0/B0/secret-path"
	in := map[string]any{"name": "security", "type": "slack-webhook", "webhook_url": hook,
		"channel_label": "#security", "events": []string{"scan.summary", "finding.new", "scan.summary"}, "enabled": true}
	ch := c.expect(201, "POST", channelsPath, in)
	if ch["webhook_url"] != nil || ch["webhook_fingerprint"] == "" || fmt.Sprint(ch["events"]) != "[scan.summary finding.new]" ||
		ch["created_by"] == "" {
		t.Fatalf("created channel: %v", ch)
	}
	id := fmt.Sprint(ch["id"])
	c.expect(409, "POST", channelsPath, in) // same name
	c.expect(409, "POST", channelsPath, with(in, "name", "slack"))
	c.expect(400, "POST", channelsPath, with(in, "name", "other", "webhook_url", "https://example.com/services/x"))
	c.expect(400, "POST", channelsPath, with(in, "name", "other", "webhook_url", "http://hooks.slack.com/services/x"))
	c.expect(400, "POST", channelsPath, with(in, "name", "other", "webhook_url", ""))
	c.expect(400, "POST", channelsPath, with(in, "name", "-bad"))
	c.expect(400, "POST", channelsPath, with(in, "name", "other", "type", "teams"))
	c.expect(400, "POST", channelsPath, with(in, "name", "other", "events", []string{"nope"}))
	c.expect(400, "POST", channelsPath, with(in, "name", "other", "channel_label", strings.Repeat("x", 81)))

	l := c.expect(200, "GET", channelsPath, nil)
	if items := l["items"].([]any); len(items) != 1 || items[0].(map[string]any)["name"] != "security" {
		t.Fatalf("list: %v", l)
	}
	if n := c.expect(200, "GET", "/api/v1/notifiers", nil)["items"].([]any); len(n) != 2 {
		t.Fatalf("/notifiers must list only config notifiers: %v", n)
	}

	// Update without webhook_url keeps the URL.
	up := c.expect(200, "PATCH", channelsPath+"/"+id, map[string]any{"name": "sec", "type": "slack-webhook", "enabled": false})
	if up["name"] != "sec" || up["enabled"] != false || up["webhook_fingerprint"] != ch["webhook_fingerprint"] || len(up["events"].([]any)) != 0 {
		t.Fatalf("update: %v", up)
	}
	up = c.expect(200, "PATCH", channelsPath+"/"+id, with(in, "name", "sec", "webhook_url", hook+"2"))
	if up["webhook_fingerprint"] == ch["webhook_fingerprint"] {
		t.Fatalf("new webhook URL must change the fingerprint: %v", up)
	}
	c.expect(400, "PATCH", channelsPath+"/"+id, with(in, "webhook_url", "https://evil.example/x"))
	c.expect(404, "PATCH", channelsPath+"/999999", in)
	c.expect(409, "PATCH", channelsPath+"/"+id, with(in, "name", "broken"))
	c.expect(404, "POST", channelsPath+"/999999/test", nil)

	c.expect(204, "DELETE", channelsPath+"/"+id, nil)
	c.expect(404, "DELETE", channelsPath+"/"+id, nil)

	// Writes need the secret store.
	nokeys := newFixture(t, false, api.Options{}).c
	nokeys.expect(200, "GET", channelsPath, nil)
	nokeys.expect(503, "POST", channelsPath, in)
	nokeys.expect(503, "PATCH", channelsPath+"/1", in)

	exerciseChannelDelivery(t)
}

// exerciseChannelDelivery sends test messages through a ChannelNotifier
// whose HTTP client routes hooks.slack.com to a local server.
func exerciseChannelDelivery(t *testing.T) {
	t.Helper()
	var delivered atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/gone") {
			http.Error(w, "no_service", http.StatusNotFound)
			return
		}
		delivered.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)

	b := make([]byte, 32)
	_, _ = rand.Read(b)
	keys, err := secret.NewKeyRing(base64.StdEncoding.EncodeToString(b))
	if err != nil {
		t.Fatal(err)
	}
	ib, err := inline.New(plugin.Config{}, plugin.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	cn := service.NewChannelNotifier(st, plugin.Deps{
		HTTP:    httpx.New(httpx.Options{Transport: rewriteHost{target}}),
		Secrets: service.NewSecretResolver(st, keys),
	}, "")
	svc := service.New(service.Deps{Store: st, Jobs: ib, Keys: keys, Notifiers: []notify.Notifier{cn}})
	c := &client{t: t, h: api.NewHandler(svc, api.Options{Version: "test"})}

	ok := c.expect(201, "POST", channelsPath, map[string]any{"name": "ok", "type": "slack-webhook",
		"webhook_url": "https://hooks.slack.com/services/T0/B0/ok", "enabled": false})
	c.expect(204, "POST", fmt.Sprintf("%s/%v/test", channelsPath, ok["id"]), nil) // even when disabled
	if delivered.Load() != 1 {
		t.Fatalf("delivered = %d, want 1", delivered.Load())
	}
	gone := c.expect(201, "POST", channelsPath, map[string]any{"name": "gone", "type": "slack-webhook",
		"webhook_url": "https://hooks.slack.com/services/T0/B0/gone", "enabled": true})
	rec := c.do("POST", fmt.Sprintf("%s/%v/test", channelsPath, gone["id"]), nil)
	if rec.Code != 502 || strings.Contains(rec.Body.String(), "/services/") {
		t.Fatalf("failed delivery = %d %s, want 502 without the webhook URL", rec.Code, rec.Body)
	}
}

// with returns a copy of m with the key/value pairs set.
func with(m map[string]any, kv ...any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// rewriteHost sends every request to target (a local test server).
type rewriteHost struct{ target *url.URL }

func (rt rewriteHost) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host, r.Host = rt.target.Scheme, rt.target.Host, ""
	return http.DefaultTransport.RoundTrip(r)
}

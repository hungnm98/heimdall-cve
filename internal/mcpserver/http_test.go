package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hungnm98/heimdall-cve/internal/service"
	"github.com/hungnm98/heimdall-cve/internal/store/memstore"
)

// bearer adds a token to every request of the client transport.
type bearer struct{ tok string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(ctx context.Context, url, tok string) (*mcp.ClientSession, error) {
	return mcp.NewClient(&mcp.Implementation{Name: "http-agent", Version: "1"}, nil).
		Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: bearer{tok}}}, nil)
}

func TestStreamableHTTP(t *testing.T) {
	st := memstore.New()
	svcs := service.New(service.Deps{Store: st})
	srv := New(svcs, Options{Audit: st}) // every tool call is audited
	hs := httptest.NewServer(RequireToken(svcs.MCPTokens, srv.HTTPHandler()))
	defer hs.Close()
	ctx := context.Background()

	if _, err := connect(ctx, hs.URL, "hmcp_wrong"); err == nil {
		t.Fatal("an unknown token must be refused")
	}
	resp, err := http.Post(hs.URL, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}

	rec, tok, err := svcs.MCPTokens.Create(ctx, "admin", service.MCPTokenInput{Name: "claude", ExpiresInDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := connect(ctx, hs.URL, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_runs"})
	if err != nil || res.IsError {
		t.Fatalf("list_runs over HTTP: %v %+v", err, res)
	}
	// A write is audited under the token's name.
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "scan_repo", Arguments: map[string]any{"repo": "acme/api"}}); err != nil {
		t.Fatal(err)
	}
	if a, _ := st.ListAudit(ctx, 0, 1); len(a) != 1 || a[0].Actor != "mcp:claude" {
		t.Fatalf("audit actor: %+v", a)
	}

	// Revoked: the open session stops working at once.
	if _, err := svcs.MCPTokens.Revoke(ctx, "admin", rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_runs"}); err == nil {
		t.Fatal("a revoked token must stop working")
	}
}

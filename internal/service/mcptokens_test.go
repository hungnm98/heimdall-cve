package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/service"
	"github.com/hungnm98/heimdall-cve/internal/store/memstore"
)

func TestMCPTokens(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	svc := service.New(service.Deps{Store: st, Now: func() time.Time { return now }}).MCPTokens

	var ve *service.ValidationError
	if _, _, err := svc.Create(ctx, "admin", service.MCPTokenInput{Name: "bad name", ExpiresInDays: 0}); !errors.As(err, &ve) ||
		ve.Fields["name"] == "" || ve.Fields["expires_in_days"] == "" {
		t.Fatalf("invalid input must be rejected: %v", err)
	}
	rec, tok, err := svc.Create(ctx, "admin", service.MCPTokenInput{Name: "claude", ExpiresInDays: 30})
	if err != nil || !strings.HasPrefix(tok, "hmcp_") || !strings.HasPrefix(tok, rec.Prefix) || rec.CreatedBy != "admin" ||
		!rec.ExpiresAt.Equal(now.AddDate(0, 0, 30)) || strings.Contains(rec.Hash, tok) {
		t.Fatalf("create: %+v %q %v", rec, tok, err)
	}
	if _, _, err := svc.Create(ctx, "admin", service.MCPTokenInput{Name: "claude", ExpiresInDays: 1}); !errors.As(err, &ve) || ve.Fields["name"] == "" {
		t.Fatalf("duplicate name: %v", err)
	}

	got, err := svc.Authenticate(ctx, tok)
	if err != nil || got.ID != rec.ID || got.LastUsedAt == nil {
		t.Fatalf("authenticate: %+v %v", got, err)
	}
	for _, bad := range []string{"", "hmcp_nope", tok + "x", strings.TrimPrefix(tok, "hmcp_")} {
		if _, err := svc.Authenticate(ctx, bad); !errors.Is(err, service.ErrInvalidToken) {
			t.Fatalf("token %q: err = %v, want ErrInvalidToken", bad, err)
		}
	}

	// Revoked: refused at once in this process (the cache entry is dropped),
	// listed with its status; a second revoke conflicts.
	rec2, tok2, err := svc.Create(ctx, "admin", service.MCPTokenInput{Name: "ci", ExpiresInDays: 7})
	must(t, err)
	if _, err := svc.Authenticate(ctx, tok2); err != nil {
		t.Fatal(err)
	}
	r, err := svc.Revoke(ctx, "bob", rec2.ID)
	if err != nil || r.RevokedBy != "bob" || r.Status(now) != model.MCPTokenRevoked {
		t.Fatalf("revoke: %+v %v", r, err)
	}
	if _, err := svc.Authenticate(ctx, tok2); !errors.Is(err, service.ErrInvalidToken) {
		t.Fatalf("revoked token: %v", err)
	}
	if _, err := svc.Revoke(ctx, "bob", rec2.ID); !errors.Is(err, service.ErrConflict) {
		t.Fatalf("revoke twice: %v", err)
	}

	now = now.AddDate(0, 0, 30) // expired at exactly ExpiresAt
	if _, err := svc.Authenticate(ctx, tok); !errors.Is(err, service.ErrInvalidToken) {
		t.Fatalf("expired token: %v", err)
	}

	must(t, svc.Delete(ctx, "admin", rec.ID))
	if err := svc.Delete(ctx, "admin", rec.ID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if l, _ := svc.List(ctx); len(l) != 1 || l[0].ID != rec2.ID {
		t.Fatalf("after delete: %+v", l)
	}
	audit, _ := st.ListAudit(ctx, 0, 10)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
		if strings.Contains(fmt.Sprint(a.Details), tok[12:]) || strings.Contains(fmt.Sprint(a.Details), tok2[12:]) {
			t.Fatal("the audit log must not hold a token")
		}
	}
	if strings.Join(actions, ",") != "mcp_token.delete,mcp_token.revoke,mcp_token.create,mcp_token.create" {
		t.Fatalf("audit: %v", actions)
	}
}

// The cache answers repeated lookups; a store change made elsewhere (another
// process) is seen once the entry expires.
func TestMCPTokenCache(t *testing.T) {
	ctx := context.Background()
	st := &countingStore{Store: memstore.New()}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	svc := service.New(service.Deps{Store: st, Catalog: st, Now: func() time.Time { return now }}).MCPTokens
	_, tok, err := svc.Create(ctx, "admin", service.MCPTokenInput{Name: "claude", ExpiresInDays: 1})
	must(t, err)
	for i := 0; i < 20; i++ {
		if _, err := svc.Authenticate(ctx, tok); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Authenticate(ctx, "hmcp_unknown"); !errors.Is(err, service.ErrInvalidToken) {
			t.Fatal(err)
		}
	}
	// 1 load + 1 reload after the first touch, and 1 for the unknown token.
	if st.lookups > 3 {
		t.Fatalf("store lookups = %d, want <= 3", st.lookups)
	}
}

type countingStore struct {
	*memstore.Store
	lookups int
}

func (c *countingStore) MCPTokenByHash(ctx context.Context, hash string) (*model.MCPToken, error) {
	c.lookups++
	return c.Store.MCPTokenByHash(ctx, hash)
}

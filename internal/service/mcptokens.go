package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/cache"
	"github.com/hungnm98/heimdall-cve/internal/model"
)

const (
	mcpTokenPrefix  = "hmcp_"
	maxTokenDays    = 365
	tokenTouchEvery = time.Minute // last_used_at precision: at most one write per token per minute

	// Authenticate caches lookups (found or not) so a busy agent does not
	// query the store on every request. Revoke and Delete drop the entry in
	// this process; another process (heimdall mcp) sees them within tokenCacheTTL.
	tokenCacheTTL  = 15 * time.Second
	tokenCacheSize = 10_000
)

var tokenName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type mcpTokensSvc struct {
	*base
	cache *cache.L1[string, *model.MCPToken] // by hash; nil value = unknown token
}

func newMCPTokens(b *base) *mcpTokensSvc {
	return &mcpTokensSvc{base: b, cache: cache.New[string, *model.MCPToken](tokenCacheSize, tokenCacheTTL)}
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (s *mcpTokensSvc) List(ctx context.Context) ([]model.MCPToken, error) {
	return s.d.Catalog.ListMCPTokens(ctx)
}

func (s *mcpTokensSvc) Create(ctx context.Context, actor Actor, in MCPTokenInput) (*model.MCPToken, string, error) {
	fe := fieldErrors{}
	name := strings.TrimSpace(in.Name)
	if !tokenName.MatchString(name) {
		fe.add("name", "1 to 64 letters, digits, '.', '_' or '-'")
	}
	if in.ExpiresInDays < 1 || in.ExpiresInDays > maxTokenDays {
		fe.add("expires_in_days", "1 to 365")
	}
	if err := fe.err(); err != nil {
		return nil, "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	tok := mcpTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	t := &model.MCPToken{
		Name: name, Prefix: tok[:len(mcpTokenPrefix)+6], Hash: hashToken(tok), CreatedBy: actorName(actor),
		CreatedAt: now, ExpiresAt: now.AddDate(0, 0, in.ExpiresInDays),
	}
	if err := s.d.Catalog.CreateMCPToken(ctx, t); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil, "", invalid("name", "a token with this name exists")
		}
		return nil, "", err
	}
	s.audit(ctx, actor, "mcp_token.create", "mcp_token", itoa(t.ID), map[string]any{
		"name": t.Name, "prefix": t.Prefix, "expires_at": t.ExpiresAt.Format(time.RFC3339),
	})
	return t, tok, nil
}

func (s *mcpTokensSvc) Revoke(ctx context.Context, actor Actor, id int64) (*model.MCPToken, error) {
	if err := s.d.Catalog.RevokeMCPToken(ctx, id, actorName(actor), s.now()); err != nil {
		return nil, err
	}
	t, err := s.d.Catalog.GetMCPToken(ctx, id)
	if err != nil {
		return nil, err
	}
	s.cache.Delete(t.Hash)
	s.audit(ctx, actor, "mcp_token.revoke", "mcp_token", itoa(id), map[string]any{"name": t.Name})
	return t, nil
}

func (s *mcpTokensSvc) Delete(ctx context.Context, actor Actor, id int64) error {
	t, err := s.d.Catalog.GetMCPToken(ctx, id)
	if err != nil {
		return err
	}
	if err := s.d.Catalog.DeleteMCPToken(ctx, id); err != nil {
		return err
	}
	s.cache.Delete(t.Hash)
	s.audit(ctx, actor, "mcp_token.delete", "mcp_token", itoa(id), map[string]any{"name": t.Name})
	return nil
}

// lookup returns the token with this hash (nil if none), from the cache when fresh.
func (s *mcpTokensSvc) lookup(ctx context.Context, hash string) (*model.MCPToken, error) {
	if t, ok := s.cache.Get(hash); ok {
		return t, nil
	}
	t, err := s.d.Catalog.MCPTokenByHash(ctx, hash)
	if errors.Is(err, ErrNotFound) {
		t, err = nil, nil
	}
	if err != nil {
		return nil, err // store errors are not cached
	}
	s.cache.Set(hash, t)
	return t, nil
}

func (s *mcpTokensSvc) Authenticate(ctx context.Context, tok string) (*model.MCPToken, error) {
	if !strings.HasPrefix(tok, mcpTokenPrefix) {
		return nil, ErrInvalidToken
	}
	hash := hashToken(tok)
	t, err := s.lookup(ctx, hash)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if t == nil || t.Status(now) != model.MCPTokenActive {
		return nil, ErrInvalidToken
	}
	cp := *t // the cached value is shared: never modify it
	if cp.LastUsedAt == nil || now.Sub(*cp.LastUsedAt) >= tokenTouchEvery {
		if err := s.d.Catalog.TouchMCPToken(ctx, cp.ID, now); err != nil && !errors.Is(err, ErrNotFound) {
			s.d.Logger.Warn("mcp token: last use not recorded", "token", cp.Name, "err", err)
		}
		cp.LastUsedAt = &now
		// Reload on the next request rather than re-Set, which would extend
		// the entry's TTL and delay a revocation made by another process.
		s.cache.Delete(hash)
	}
	return &cp, nil
}

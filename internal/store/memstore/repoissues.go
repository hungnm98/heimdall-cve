package memstore

import (
	"context"
	"fmt"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

func (s *Store) GetRepoIssue(_ context.Context, repo string) (*model.RepoIssue, error) {
	in := &s.intel
	in.mu.Lock()
	defer in.mu.Unlock()
	i, ok := in.issues[repo]
	if !ok {
		return nil, fmt.Errorf("repo issue %q: %w", repo, store.ErrNotFound)
	}
	return &i, nil
}

func (s *Store) SaveRepoIssue(_ context.Context, i *model.RepoIssue) error {
	in := &s.intel
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.issues == nil {
		in.issues = map[string]model.RepoIssue{}
	}
	now := time.Now().UTC()
	i.CreatedAt, i.UpdatedAt = now, now
	if prev, ok := in.issues[i.Repo]; ok {
		i.CreatedAt = prev.CreatedAt
	}
	in.issues[i.Repo] = *i
	return nil
}

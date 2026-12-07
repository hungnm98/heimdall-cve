package postgres

import (
	"context"
	"errors"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/jackc/pgx/v5"
)

func (s *Store) GetRepoIssue(ctx context.Context, repo string) (*model.RepoIssue, error) {
	var i model.RepoIssue
	err := s.pool.QueryRow(ctx, `SELECT repo, number, url, last_review_id, created_at, updated_at
		FROM repo_issues WHERE repo = $1`, repo).
		Scan(&i.Repo, &i.Number, &i.URL, &i.LastReviewID, &i.CreatedAt, &i.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("repo issue", repo)
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

func (s *Store) SaveRepoIssue(ctx context.Context, i *model.RepoIssue) error {
	return s.pool.QueryRow(ctx, `INSERT INTO repo_issues (repo, number, url, last_review_id)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (repo) DO UPDATE SET number = EXCLUDED.number, url = EXCLUDED.url,
			last_review_id = EXCLUDED.last_review_id, updated_at = now()
		RETURNING created_at, updated_at`,
		i.Repo, i.Number, i.URL, i.LastReviewID).Scan(&i.CreatedAt, &i.UpdatedAt)
}

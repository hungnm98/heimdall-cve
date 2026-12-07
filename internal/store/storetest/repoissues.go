package storetest

import (
	"context"
	"errors"
	"testing"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

func testRepoIssues(t *testing.T, in store.Intel) {
	ctx := context.Background()
	if _, err := in.GetRepoIssue(ctx, "acme/api"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetRepoIssue(none) err = %v, want ErrNotFound", err)
	}
	i := &model.RepoIssue{Repo: "acme/api", Number: 7, URL: "https://github.com/acme/api/issues/7", LastReviewID: 3}
	if err := in.SaveRepoIssue(ctx, i); err != nil {
		t.Fatal(err)
	}
	if i.CreatedAt.IsZero() || i.UpdatedAt.IsZero() {
		t.Fatalf("SaveRepoIssue did not set times: %+v", i)
	}
	created := i.CreatedAt
	got, err := in.GetRepoIssue(ctx, "acme/api")
	if err != nil || got.Number != 7 || got.URL != i.URL || got.LastReviewID != 3 || !got.CreatedAt.Equal(created) {
		t.Fatalf("GetRepoIssue = %+v, %v", got, err)
	}
	// Replace: a new review posted, then a new issue after the old one closed.
	upd := &model.RepoIssue{Repo: "acme/api", Number: 9, URL: "https://github.com/acme/api/issues/9", LastReviewID: 5}
	if err := in.SaveRepoIssue(ctx, upd); err != nil {
		t.Fatal(err)
	}
	got, err = in.GetRepoIssue(ctx, "acme/api")
	if err != nil || got.Number != 9 || got.LastReviewID != 5 || got.UpdatedAt.Before(got.CreatedAt) {
		t.Fatalf("GetRepoIssue after replace = %+v, %v", got, err)
	}
	if _, err := in.GetRepoIssue(ctx, "acme/web"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetRepoIssue(other repo) err = %v", err)
	}
	if _, err := in.GetRepoIssue(ctx, "ACME/api"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetRepoIssue is case-insensitive: %v", err)
	}
}

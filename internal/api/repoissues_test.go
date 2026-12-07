package api_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/api"
	"github.com/hungnm98/heimdall-cve/internal/config"
	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/service"
	"github.com/hungnm98/heimdall-cve/internal/store/memstore"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

const reviewIssuePath = "/api/v1/repos/acme/api/review/issue"

// fakeIssues is a provider with GitHub issues.
type fakeIssues struct {
	fakeProvider
	issueErr error
	next     int
}

func (f *fakeIssues) CreateIssue(_ context.Context, r model.Repo, _, _ string, _ []string) (int, string, error) {
	if f.issueErr != nil {
		return 0, "", f.issueErr
	}
	f.next++
	return f.next, fmt.Sprintf("https://github.com/%s/issues/%d", r.FullName(), f.next), nil
}

func (f *fakeIssues) CommentIssue(_ context.Context, r model.Repo, n int, _ string) (string, error) {
	if f.issueErr != nil {
		return "", f.issueErr
	}
	return fmt.Sprintf("https://github.com/%s/issues/%d#issuecomment-1", r.FullName(), n), nil
}

func (f *fakeIssues) IssueOpen(context.Context, model.Repo, int) (bool, error) {
	return true, f.issueErr
}

// exerciseRepoIssues calls every POST /repos/{owner}/{name}/review/issue
// response documented in api/openapi.yaml (TestOpenAPIContract checks the
// coverage). f has no issues.auth: 503.
func exerciseRepoIssues(t *testing.T, f *fixture) {
	t.Helper()
	f.c.expect(503, "POST", reviewIssuePath, nil)

	ctx := context.Background()
	st := memstore.New()
	prov := &fakeIssues{}
	cfg := &config.Config{Issues: config.IssuesConfig{Auth: "gh-issues"}}
	svc := service.New(service.Deps{
		Config: cfg, Store: st,
		ProviderFor: func(_ context.Context, tg model.Target) (vcs.Provider, error) {
			if tg.Auth != "gh-issues" {
				return nil, errors.New("wrong auth profile")
			}
			return prov, nil
		},
	})
	c := &client{t: t, h: api.NewHandler(svc, api.Options{Version: "test"})}
	if err := st.SaveAuthProfile(ctx, &model.AuthProfile{Name: "pat", Type: "token", Origin: model.OriginUI}); err != nil {
		t.Fatal(err)
	}
	tg := &model.TargetSpec{Target: model.Target{Kind: model.TargetOrg, Provider: "github", Owner: "acme", Auth: "pat", ListAuth: "pat"},
		Enabled: true, Origin: model.OriginUI}
	if err := st.SaveTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	if err := st.UpsertRepos(ctx, tg.ID, []model.Repo{{Provider: "github", Host: "github.com", Owner: "acme", Name: "api",
		DefaultBranch: "main", Ref: "main", HTMLURL: "https://github.com/acme/api"}}, at); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkRepoScanned(ctx, "acme/api", "main", "aaaaaaaa1111", at); err != nil {
		t.Fatal(err)
	}

	c.expect(404, "POST", "/api/v1/repos/acme/nope/review/issue", nil)
	c.expect(404, "POST", reviewIssuePath, nil) // no review yet
	rv := &model.RepoReview{Repo: "acme/api", Branch: "main", HeadSHA: "aaaaaaaa1111", Verdict: model.RepoVerdictWatch, Score: 40,
		Summary: "lodash prototype pollution, not reachable from user input", Confidence: model.ConfidenceMedium,
		ReviewedBy: "claude", ReviewedAt: at}
	if err := st.SaveRepoReview(ctx, rv); err != nil {
		t.Fatal(err)
	}
	if s := c.expect(200, "GET", "/api/v1/repos/acme/api/review", nil); s["issues_enabled"] != true || s["issue"] != nil {
		t.Fatalf("review before publishing: %v", s)
	}
	p := c.expect(200, "POST", reviewIssuePath, nil)
	if p["number"] != float64(1) || p["created"] != true || p["url"] != "https://github.com/acme/api/issues/1" {
		t.Fatalf("published: %v", p)
	}
	s := c.expect(200, "GET", "/api/v1/repos/acme/api/review", nil)
	if is, _ := s["issue"].(map[string]any); is == nil || is["number"] != float64(1) || is["published_latest"] != true {
		t.Fatalf("review after publishing: %v", s)
	}
	c.expect(409, "POST", reviewIssuePath, nil) // already published

	rv2 := *rv
	rv2.ID, rv2.Score = 0, 45
	if err := st.SaveRepoReview(ctx, &rv2); err != nil {
		t.Fatal(err)
	}
	prov.issueErr = errors.New("github: HTTP 403: Resource not accessible by personal access token")
	if pr := c.expect(502, "POST", reviewIssuePath, nil); !strings.Contains(fmt.Sprint(pr["detail"]), "403") {
		t.Fatalf("upstream problem: %v", pr)
	}
	prov.issueErr = nil
	if p := c.expect(200, "POST", reviewIssuePath, nil); p["created"] != false || p["number"] != float64(1) {
		t.Fatalf("comment: %v", p)
	}
}

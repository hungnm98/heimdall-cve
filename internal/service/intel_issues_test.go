package service_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/config"
	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/service"
	"github.com/hungnm98/heimdall-cve/internal/store/memstore"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

// fakeTracker is a provider with issues.
type fakeTracker struct {
	fakeProvider
	next     int
	open     map[int]bool
	titles   []string
	bodies   []string
	labels   [][]string
	comments []int
	err      error
}

func (f *fakeTracker) CreateIssue(_ context.Context, r model.Repo, title, body string, labels []string) (int, string, error) {
	if f.err != nil {
		return 0, "", f.err
	}
	f.next++
	f.open[f.next] = true
	f.titles, f.bodies, f.labels = append(f.titles, title), append(f.bodies, body), append(f.labels, labels)
	return f.next, "https://github.com/" + r.FullName() + "/issues/" + strconv.Itoa(f.next), nil
}

func (f *fakeTracker) CommentIssue(_ context.Context, r model.Repo, n int, body string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.comments, f.bodies = append(f.comments, n), append(f.bodies, body)
	return "https://github.com/" + r.FullName() + "/issues/" + strconv.Itoa(n) + "#issuecomment-" + strconv.Itoa(len(f.comments)), nil
}

func (f *fakeTracker) IssueOpen(_ context.Context, _ model.Repo, n int) (bool, error) {
	return f.open[n], f.err
}

type issuesEnv struct {
	st      *memstore.Store
	cfg     *config.Config
	tracker *fakeTracker
	prov    vcs.Provider
	targets []model.Target
	svc     *service.Services
}

func newIssuesEnv(t *testing.T, auth string) *issuesEnv {
	t.Helper()
	e := &issuesEnv{st: memstore.New(), cfg: &config.Config{}, tracker: &fakeTracker{open: map[int]bool{}}}
	e.prov = e.tracker
	e.cfg.Issues.Auth = auth
	e.cfg.Server.PublicURL = "https://heimdall.example/"
	e.svc = service.New(service.Deps{
		Config: e.cfg, Store: e.st,
		ProviderFor: func(_ context.Context, tg model.Target) (vcs.Provider, error) {
			e.targets = append(e.targets, tg)
			return e.prov, nil
		},
		Now: func() time.Time { return t0 },
	})
	ctx := context.Background()
	must(t, e.st.SaveAuthProfile(ctx, &model.AuthProfile{Name: "read", Type: "token", Origin: model.OriginUI}))
	tg := &model.TargetSpec{Target: model.Target{Kind: model.TargetOrg, Provider: "github", BaseURL: "https://ghe.example/api/v3",
		Owner: "acme", Auth: "read", ListAuth: "read"}, Enabled: true, Origin: model.OriginUI}
	must(t, e.st.SaveTarget(ctx, tg))
	must(t, e.st.UpsertRepos(ctx, tg.ID, []model.Repo{{Provider: "github", Host: "ghe.example", Owner: "acme", Name: "api",
		DefaultBranch: "main", Ref: "main", HTMLURL: "https://ghe.example/acme/api"}}, t0))
	return e
}

func (e *issuesEnv) review(t *testing.T, verdict model.RepoVerdict, score float64, issues ...model.CodeIssue) *model.RepoReview {
	t.Helper()
	r := &model.RepoReview{Repo: "acme/api", Branch: "main", HeadSHA: "0123456789abcdef0123456789abcdef01234567", Verdict: verdict,
		Score: score, Summary: "SQL built from the search query; lodash prototype pollution reachable. cc @acme/security",
		Evidence: []string{"https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"}, Confidence: model.ConfidenceMedium,
		ReviewedBy: "claude", ReviewedAt: t0, CodeScope: model.CodeScopeFull, CodeIssues: issues}
	must(t, e.st.SaveRepoReview(context.Background(), r))
	return r
}

func TestPublishRepoReview(t *testing.T) {
	ctx := context.Background()
	e := newIssuesEnv(t, "gh-issues")
	in := e.svc.Intel
	if !in.IssuesEnabled() {
		t.Fatal("IssuesEnabled = false with issues.auth set")
	}
	if i, err := in.RepoIssue(ctx, "acme/api"); i != nil || err != nil {
		t.Fatalf("RepoIssue before publishing = %+v, %v", i, err)
	}
	if _, err := in.PublishRepoReview(ctx, "alice", "acme/api"); !errors.Is(err, service.ErrNotFound) || !strings.Contains(err.Error(), "no agent review") {
		t.Fatalf("publish without review: %v", err)
	}
	if _, err := in.PublishRepoReview(ctx, "alice", "acme/nope"); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("publish unknown repo: %v", err)
	}

	r1 := e.review(t, model.RepoVerdictActionRequired, 72, model.CodeIssue{
		Title: "SQL injection in search", Severity: model.SeverityHigh, File: "app/models/search.rb", Line: 42, CWE: "CWE-89",
		Detail: "params[:q] is interpolated into a where clause.", Fix: "Use a bound parameter.", Status: model.CodeIssueNew})
	p, err := in.PublishRepoReview(ctx, "alice", "acme/api")
	must(t, err)
	if !p.Created || p.Issue.Number != 1 || p.Issue.LastReviewID != r1.ID || p.URL != "https://github.com/acme/api/issues/1" {
		t.Fatalf("first publish = %+v", p)
	}
	tg := e.targets[0]
	if tg.Auth != "gh-issues" || tg.ListAuth != "gh-issues" || tg.Kind != model.TargetRepo || tg.Owner != "acme" || tg.Name != "api" ||
		tg.BaseURL != "https://ghe.example/api/v3" || tg.Provider != "github" {
		t.Fatalf("provider target = %+v", tg)
	}
	if e.tracker.titles[0] != "Heimdall security review: Action required, risk 72/100" || e.tracker.labels[0][0] != "heimdall-security" {
		t.Fatalf("title %q labels %v", e.tracker.titles[0], e.tracker.labels[0])
	}
	body := e.tracker.bodies[0]
	t.Logf("issue body:\n%s", body)
	for _, want := range []string{
		"**Verdict:** Action required · **Risk:** 72/100 · **Confidence:** medium",
		"[`0123456789ab`](https://ghe.example/acme/api/commit/0123456789abcdef0123456789abcdef01234567) on `main`",
		"reviewed by claude, 2026-01-10 12:00 UTC",
		"AI review, unverified",
		"### Code issues",
		"- **HIGH** SQL injection in search _(new)_",
		"[`app/models/search.rb:42`](https://ghe.example/acme/api/blob/0123456789abcdef0123456789abcdef01234567/app/models/search.rb#L42)",
		"CWE-89", "Fix: Use a bound parameter.",
		"- https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
		"(https://heimdall.example/#/repos/acme/api)",
		"cc @​acme/security", // no team ping
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body misses %q", want)
		}
	}
	if i, _ := in.RepoIssue(ctx, "acme/api"); i == nil || i.Number != 1 || i.LastReviewID != r1.ID {
		t.Fatalf("stored issue = %+v", i)
	}

	// Same review again: conflict, nothing posted.
	if _, err := in.PublishRepoReview(ctx, "alice", "acme/api"); !errors.Is(err, service.ErrConflict) {
		t.Fatalf("republish: %v", err)
	}

	// A new review comments on the open issue.
	e.cfg.Issues.Labels = []string{"security"}
	r2 := e.review(t, model.RepoVerdictOK, 10)
	p, err = in.PublishRepoReview(ctx, "bob", "acme/api")
	must(t, err)
	if p.Created || p.Issue.Number != 1 || p.Issue.LastReviewID != r2.ID || !strings.Contains(p.URL, "#issuecomment-1") ||
		p.Issue.URL != "https://github.com/acme/api/issues/1" {
		t.Fatalf("comment publish = %+v", p)
	}
	if strings.Contains(e.tracker.bodies[1], "### Code issues") {
		t.Fatal("body lists code issues when there are none")
	}

	// The issue was closed: the next review opens a new one, with the configured labels.
	e.tracker.open[1] = false
	r3 := e.review(t, model.RepoVerdictWatch, 40)
	p, err = in.PublishRepoReview(ctx, "bob", "acme/api")
	must(t, err)
	if !p.Created || p.Issue.Number != 2 || p.Issue.LastReviewID != r3.ID || e.tracker.labels[1][0] != "security" {
		t.Fatalf("reopen publish = %+v labels %v", p, e.tracker.labels)
	}

	// GitHub refusing: an upstream error, nothing recorded.
	e.tracker.err = errors.New("github: HTTP 403")
	e.review(t, model.RepoVerdictWatch, 41)
	var ue *service.UpstreamError
	if _, err := in.PublishRepoReview(ctx, "bob", "acme/api"); !errors.As(err, &ue) {
		t.Fatalf("GitHub failure: %v", err)
	}
	if i, _ := in.RepoIssue(ctx, "acme/api"); i.LastReviewID != r3.ID {
		t.Fatalf("failure recorded: %+v", i)
	}

	n := 0
	es, err := e.st.ListAudit(ctx, 0, 0)
	must(t, err)
	for _, a := range es {
		if a.Action == "agent.repo_review.publish" {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d publish audit entries, want 3", n)
	}
}

func TestPublishRepoReviewUnavailable(t *testing.T) {
	ctx := context.Background()
	e := newIssuesEnv(t, "")
	e.review(t, model.RepoVerdictWatch, 40)
	if e.svc.Intel.IssuesEnabled() {
		t.Fatal("IssuesEnabled without issues.auth")
	}
	if _, err := e.svc.Intel.PublishRepoReview(ctx, "alice", "acme/api"); !errors.Is(err, service.ErrUnavailable) {
		t.Fatalf("publish without issues.auth: %v", err)
	}
	// A provider without issues.
	e.cfg.Issues.Auth = "gh-issues"
	e.prov = &fakeProvider{}
	if _, err := e.svc.Intel.PublishRepoReview(ctx, "alice", "acme/api"); !errors.Is(err, service.ErrUnavailable) {
		t.Fatalf("publish with a provider without issues: %v", err)
	}
}

func TestPublishRepoReviewBodyLimit(t *testing.T) {
	ctx := context.Background()
	e := newIssuesEnv(t, "gh-issues")
	var issues []model.CodeIssue
	for i := 0; i < 100; i++ {
		issues = append(issues, model.CodeIssue{Title: "issue", Severity: model.SeverityLow, File: "a.go", Line: i + 1,
			Detail: strings.Repeat("d", 4000), Fix: strings.Repeat("f", 4000), Status: model.CodeIssueNew})
	}
	e.review(t, model.RepoVerdictWatch, 40, issues...)
	_, err := e.svc.Intel.PublishRepoReview(ctx, "alice", "acme/api")
	must(t, err)
	body := e.tracker.bodies[0]
	if n := len([]rune(body)); n > 65536 || strings.Count(body, "- **LOW** issue") != 100 {
		t.Fatalf("body: %d characters, %d issues", n, strings.Count(body, "- **LOW** issue"))
	}
}

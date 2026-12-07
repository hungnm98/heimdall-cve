package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/service"
)

// reviewEnv seeds acme/api (scanned, findings) and acme/web (scanned, clean)
// and acme/new (never scanned).
func reviewEnv(t *testing.T, writes bool) *intelEnv {
	t.Helper()
	e := newIntelEnv(t, writes, false)
	ctx := context.Background()
	must(t, e.st.SaveAuthProfile(ctx, &model.AuthProfile{Name: "pat", Type: "token", Origin: model.OriginUI}))
	tg := &model.TargetSpec{Target: model.Target{Kind: model.TargetOrg, Provider: "github", Owner: "acme", Auth: "pat", ListAuth: "pat"},
		Enabled: true, Origin: model.OriginUI}
	must(t, e.st.SaveTarget(ctx, tg))
	var rs []model.Repo
	for _, n := range []string{"api", "web", "new"} {
		rs = append(rs, model.Repo{Provider: "github", Host: "github.com", Owner: "acme", Name: n, DefaultBranch: "main", Ref: "main",
			HTMLURL: "https://github.com/acme/" + n})
	}
	must(t, e.st.UpsertRepos(ctx, tg.ID, rs, t0))
	must(t, e.st.MarkRepoScanned(ctx, "acme/api", "main", "aaaaaaaa1111", t0))
	must(t, e.st.MarkRepoScanned(ctx, "acme/web", "main", "bbbbbbbb1111", t0))
	must(t, e.st.ReplaceInventory(ctx, "acme/api", []model.InventoryItem{
		inv("", "lodash", "4.17.15", true), inv("", "left-pad", "1.3.0", false)}, t0))
	recordOpen(t, e, "acme/api", reviewFinding("acme/api", "GHSA-1", "lodash", model.SeverityHigh))
	return e
}

func reviewFinding(repo, adv, pkg string, sev model.Severity) model.Finding {
	f := model.Finding{Kind: model.KindDependency, Provider: "github", Repo: repo, ManifestPath: "package.json",
		Package: model.NewPackage(model.EcosystemNPM, pkg, "1.0.0"), AdvisoryID: adv, Severity: sev}
	f.ComputeID()
	return f
}

// recordOpen records a scan of repo whose open findings are exactly fs.
func recordOpen(t *testing.T, e *intelEnv, repo string, fs ...model.Finding) {
	t.Helper()
	ctx := context.Background()
	run := &model.ScanRun{StartedAt: e.now}
	must(t, e.st.StartRun(ctx, run))
	if _, err := e.st.RecordFindings(ctx, run.ID, []string{repo}, fs, e.now); err != nil {
		t.Fatal(err)
	}
}

func TestRepoReviewFlow(t *testing.T) {
	e := reviewEnv(t, true)
	ctx := context.Background()
	in := e.svc.Intel

	// Never reviewed: a full review, and only repos with open findings queue.
	c, err := in.RepoReviewContext(ctx, "acme/api", 5)
	must(t, err)
	if c.Mode != service.ReviewFull || c.Latest != nil || c.OpenTotal != 1 || c.DirectDeps != 1 {
		t.Fatalf("first context: %+v", c)
	}
	q, err := in.RepoReviewQueue(ctx, 0, false)
	must(t, err)
	if len(q) != 1 || q[0].Repo.FullName() != "acme/api" || q[0].Mode != service.ReviewFull {
		t.Fatalf("queue: %+v", q)
	}
	if q, _ := in.RepoReviewQueue(ctx, 0, true); len(q) != 2 { // + clean acme/web; never-scanned acme/new never
		t.Fatalf("queue with clean repos: %+v", q)
	}

	// Submitting checks the head and the fields.
	good := service.RepoReviewInput{Repo: "acme/api", HeadSHA: "aaaaaaaa", Verdict: model.RepoVerdictWatch, Score: 55,
		Summary: "lodash prototype pollution, reachable from the API input parser", Confidence: model.ConfidenceMedium}
	bad := good
	bad.HeadSHA = "deadbeef"
	var ve *service.ValidationError
	if _, err := in.SubmitRepoReview(ctx, "agent", bad); !errors.As(err, &ve) || ve.Fields["head_sha"] == "" {
		t.Fatalf("stale head must be rejected: %v", err)
	}
	bad = good
	bad.Verdict, bad.Summary = "meh", "short"
	if _, err := in.SubmitRepoReview(ctx, "agent", bad); !errors.As(err, &ve) || ve.Fields["verdict"] == "" || ve.Fields["summary"] == "" {
		t.Fatalf("bad verdict and summary must be rejected: %v", err)
	}
	bad = good
	bad.CodeScope = model.CodeScopeDiff // no earlier review to diff against
	bad.CodeIssues = []model.CodeIssue{{Title: "x", Severity: "bad", File: "../etc/passwd", Line: -1, CWE: "89", Detail: "", Status: "maybe"}}
	if _, err := in.SubmitRepoReview(ctx, "agent", bad); !errors.As(err, &ve) || ve.Fields["code_scope"] == "" ||
		ve.Fields["code_issues[0].title"] == "" || ve.Fields["code_issues[0].severity"] == "" || ve.Fields["code_issues[0].file"] == "" ||
		ve.Fields["code_issues[0].line"] == "" || ve.Fields["code_issues[0].cwe"] == "" || ve.Fields["code_issues[0].detail"] == "" ||
		ve.Fields["code_issues[0].status"] == "" {
		t.Fatalf("bad code part must be rejected: %v", err)
	}
	bad = good
	bad.CodeIssues = []model.CodeIssue{{Title: "Issue without code read", Severity: "LOW", File: "a.go", Detail: "x"}}
	if _, err := in.SubmitRepoReview(ctx, "agent", bad); !errors.As(err, &ve) || ve.Fields["code_issues"] == "" {
		t.Fatalf("code issues with scope none must be rejected: %v", err)
	}
	r1, err := in.SubmitRepoReview(ctx, "agent", good)
	must(t, err)
	if r1.HeadSHA != "aaaaaaaa1111" || r1.Branch != "main" || r1.BaseSHA != "" || len(r1.Findings) != 1 ||
		len(r1.Deps) != 1 || r1.Deps[0] != "npm/lodash@4.17.15" {
		t.Fatalf("stored review: %+v", r1)
	}

	// Reviewed, nothing changed: fresh, off the queue.
	c, _ = in.RepoReviewContext(ctx, "acme/api", 5)
	if c.Mode != service.ReviewFresh || c.Latest == nil || c.Latest.ID != r1.ID {
		t.Fatalf("after review: %+v", c)
	}
	if q, _ := in.RepoReviewQueue(ctx, 0, false); len(q) != 0 {
		t.Fatalf("queue after review: %+v", q)
	}

	// A new head is code to review, even without a finding or dependency change.
	must(t, e.st.MarkRepoScanned(ctx, "acme/api", "main", "cccccccc2222", t0.Add(time.Hour)))
	if c, _ := in.RepoReviewContext(ctx, "acme/api", 5); c.Mode != service.ReviewDelta || !c.Delta.CodeChanged ||
		c.Delta.CompareURL == "" || len(c.Delta.NewFindings) != 0 || c.CloneURL != "git@github.com:acme/api.git" {
		t.Fatalf("moved head, same findings: %+v", c)
	}

	// A new finding, a fixed one and a dependency bump: only the delta is shown.
	e.now = t0.Add(2 * time.Hour)
	recordOpen(t, e, "acme/api", reviewFinding("acme/api", "GHSA-2", "axios", model.SeverityCritical))
	must(t, e.st.ReplaceInventory(ctx, "acme/api", []model.InventoryItem{inv("", "lodash", "4.17.21", true)}, e.now))
	c, err = in.RepoReviewContext(ctx, "acme/api", 5)
	must(t, err)
	d := c.Delta
	if c.Mode != service.ReviewDelta || !d.CodeChanged || len(d.NewFindings) != 1 || d.NewFindings[0].AdvisoryID != "GHSA-2" ||
		len(d.ResolvedFindings) != 1 || len(d.AddedDeps) != 1 || d.AddedDeps[0] != "npm/lodash@4.17.21" ||
		len(d.RemovedDeps) != 1 || d.SinceSHA != "aaaaaaaa1111" || d.HeadSHA != "cccccccc2222" ||
		d.CompareURL != "https://github.com/acme/api/compare/aaaaaaaa1111...cccccccc2222" {
		t.Fatalf("delta: %+v", d)
	}
	q, _ = in.RepoReviewQueue(ctx, 0, false)
	if len(q) != 1 || q[0].Mode != service.ReviewDelta || q[0].NewFindings != 1 || q[0].ResolvedFindings != 1 || q[0].DepChanges != 2 ||
		!strings.Contains(q[0].Reason, "code changed") {
		t.Fatalf("queue with a delta: %+v", q)
	}

	// The next review builds on the previous one, which becomes history; it
	// reads the diff and keeps the earlier code issues with their status.
	good.HeadSHA, good.Verdict = "cccccccc2222", model.RepoVerdictActionRequired
	good.CodeScope, good.CodeIssues = model.CodeScopeDiff, []model.CodeIssue{
		{Title: "Old weak hash, now fixed", Severity: model.SeverityLow, File: "auth/hash.go", Line: 3, Detail: "md5", Status: model.CodeIssueResolved},
		{Title: "SQL built from request input", Severity: "high", File: "api/orders.go", Line: 42, CWE: "cwe-89",
			Detail: "`q` is concatenated into the query", Fix: "use a placeholder"},
	}
	r2, err := in.SubmitRepoReview(ctx, "agent", good)
	must(t, err)
	if r2.CodeScope != model.CodeScopeDiff || len(r2.CodeIssues) != 2 || r2.CodeIssues[0].Severity != model.SeverityHigh ||
		r2.CodeIssues[0].CWE != "CWE-89" || r2.CodeIssues[0].Status != model.CodeIssueNew || r2.CodeIssues[1].Status != model.CodeIssueResolved {
		t.Fatalf("code issues (worst first, resolved last): %+v", r2.CodeIssues)
	}
	c, _ = in.RepoReviewContext(ctx, "acme/api", 5)
	if r2.BaseSHA != "aaaaaaaa1111" || c.Mode != service.ReviewFresh || c.Latest.ID != r2.ID || len(c.History) != 1 || c.History[0].ID != r1.ID {
		t.Fatalf("second review: %+v / %+v", r2, c)
	}
	latest, err := in.LatestRepoReviews(ctx, []string{"acme/api", "acme/web"})
	must(t, err)
	if len(latest) != 1 || latest["acme/api"].ID != r2.ID {
		t.Fatalf("LatestRepoReviews: %+v", latest)
	}
}

func TestRepoReviewNeedsWrites(t *testing.T) {
	e := reviewEnv(t, false)
	_, err := e.svc.Intel.SubmitRepoReview(context.Background(), "agent", service.RepoReviewInput{Repo: "acme/api"})
	if !errors.Is(err, service.ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
}

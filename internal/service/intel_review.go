package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

// Repo reviews: an agent's security call on a repo's primary branch at one
// commit. Each review keeps the open findings and direct dependencies it
// saw, so the next one only covers what changed since.

var repoVerdicts = []model.RepoVerdict{model.RepoVerdictOK, model.RepoVerdictWatch, model.RepoVerdictActionRequired}

const (
	// reviewContextFindings caps the findings listed for a full review (the
	// agent pages through get_findings for more).
	reviewContextFindings = 50
	minHeadPrefix         = 7
)

// repoSnapshot is what a review records about a repo.
type repoSnapshot struct {
	open []model.Finding // open primary-branch findings, worst first
	deps []string        // direct dependencies, sorted, distinct
}

func depKey(p model.Package) string { return string(p.Ecosystem) + "/" + p.Name + "@" + p.Version }

func (s *intelSvc) snapshot(ctx context.Context, repo string) (repoSnapshot, error) {
	all, err := s.snapshots(ctx, repo)
	return all[repo], err
}

// snapshots returns the snapshot of repo, or of every repo when repo is ""
// (one pass over open findings and direct dependencies).
func (s *intelSvc) snapshots(ctx context.Context, repo string) (map[string]repoSnapshot, error) {
	out := map[string]repoSnapshot{}
	err := eachFinding(ctx, s.d.Store, store.FindingFilter{Repo: repo, Status: model.StatusOpen, DefaultBranchOnly: true},
		func(f model.Finding) {
			sn := out[f.Repo]
			sn.open = append(sn.open, f)
			out[f.Repo] = sn
		})
	if err != nil {
		return nil, err
	}
	items, err := s.st.ListInventory(ctx, store.InventoryFilter{Repo: repo, DirectOnly: true})
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		sn := out[it.Repo]
		sn.deps = append(sn.deps, depKey(it.Package))
		out[it.Repo] = sn
	}
	for name, sn := range out {
		slices.Sort(sn.deps)
		sn.deps = slices.Compact(sn.deps)
		out[name] = sn
	}
	return out, nil
}

// sortedDiff returns the items of a not in b and of b not in a (both sorted).
func sortedDiff(a, b []string) (onlyA, onlyB []string) {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case j == len(b) || (i < len(a) && a[i] < b[j]):
			onlyA = append(onlyA, a[i])
			i++
		case i == len(a) || b[j] < a[i]:
			onlyB = append(onlyB, b[j])
			j++
		default:
			i, j = i+1, j+1
		}
	}
	return onlyA, onlyB
}

// repoDelta compares the current state of rec with what review r saw.
func repoDelta(r model.RepoReview, rec model.RepoRecord, sn repoSnapshot) RepoDelta {
	d := RepoDelta{SinceSHA: r.HeadSHA, HeadSHA: rec.LastHeadSHA}
	seen := make(map[string]bool, len(r.Findings))
	for _, id := range r.Findings {
		seen[id] = true
	}
	ids := make([]string, 0, len(sn.open))
	for _, f := range sn.open {
		ids = append(ids, f.ID)
		if !seen[f.ID] {
			d.NewFindings = append(d.NewFindings, f)
		}
	}
	slices.Sort(ids)
	d.ResolvedFindings, _ = sortedDiff(r.Findings, ids)
	d.RemovedDeps, d.AddedDeps = sortedDiff(r.Deps, sn.deps)
	d.CodeChanged = d.SinceSHA != "" && d.HeadSHA != "" && d.SinceSHA != d.HeadSHA
	if d.CodeChanged && rec.Provider == "github" && rec.HTMLURL != "" {
		d.CompareURL = strings.TrimSuffix(rec.HTMLURL, "/") + "/compare/" + d.SinceSHA + "..." + d.HeadSHA
	}
	return d
}

func (s *intelSvc) LatestRepoReviews(ctx context.Context, repos []string) (map[string]model.RepoReview, error) {
	l, err := s.st.LatestRepoReviews(ctx, repos)
	if err != nil {
		return nil, err
	}
	out := make(map[string]model.RepoReview, len(l))
	for _, r := range l {
		out[r.Repo] = r
	}
	return out, nil
}

func (s *intelSvc) RepoReviewContext(ctx context.Context, repo string, historyLimit int) (*RepoReviewContext, error) {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil, invalid("repo", "required (owner/name)")
	}
	rec, err := s.d.Catalog.GetRepo(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("repo %q: %w", repo, err)
	}
	reviews, err := s.st.RepoReviews(ctx, repo, ClampLimit(historyLimit)+1)
	if err != nil {
		return nil, err
	}
	sn, err := s.snapshot(ctx, repo)
	if err != nil {
		return nil, err
	}
	c := &RepoReviewContext{Repo: *rec, Mode: ReviewFull, CloneURL: cloneURL(*rec)}
	if len(reviews) == 0 {
		c.OpenTotal, c.DirectDeps = len(sn.open), len(sn.deps)
		c.OpenFindings = sn.open[:min(len(sn.open), reviewContextFindings)]
		return c, nil
	}
	c.Latest, c.History = &reviews[0], reviews[1:]
	d := repoDelta(reviews[0], *rec, sn)
	c.Delta, c.Mode = &d, ReviewDelta
	if d.Empty() {
		c.Mode = ReviewFresh
	}
	return c, nil
}

func (s *intelSvc) RepoReviewQueue(ctx context.Context, limit int, includeClean bool) ([]RepoReviewQueueItem, error) {
	limit = ClampLimit(limit)
	// Every repo, most at risk first (one page of the catalog at a time).
	var repos []model.RepoRecord
	f := store.RepoFilter{Sort: store.RepoSortRisk, Limit: 500}
	for {
		page, err := s.d.Catalog.ListRepos(ctx, f)
		if err != nil {
			return nil, err
		}
		repos = append(repos, page...)
		if len(page) < f.Limit {
			break
		}
		f.After = store.RepoCursor(page[len(page)-1], f)
	}
	latest, err := s.LatestRepoReviews(ctx, nil)
	if err != nil {
		return nil, err
	}
	var snaps map[string]repoSnapshot // loaded once, when a reviewed repo is reached
	var out []RepoReviewQueueItem
	for _, rec := range repos {
		if len(out) == limit {
			break
		}
		if rec.LastHeadSHA == "" || rec.Archived {
			continue // never scanned: nothing to review yet
		}
		name := rec.FullName()
		r, reviewed := latest[name]
		if !reviewed {
			open := 0
			for _, n := range rec.OpenBySeverity {
				open += n
			}
			if open == 0 && !includeClean {
				continue
			}
			out = append(out, RepoReviewQueueItem{Repo: rec, Mode: ReviewFull,
				Reason: fmt.Sprintf("never reviewed; %d open finding(s)", open)})
			continue
		}
		// Even at the same commit, a new advisory adds findings: always compare.
		if snaps == nil {
			if snaps, err = s.snapshots(ctx, ""); err != nil {
				return nil, err
			}
		}
		d := repoDelta(r, rec, snaps[name])
		if d.Empty() {
			continue
		}
		code := ""
		if d.CodeChanged {
			code = ", code changed (" + short(d.SinceSHA) + ".." + short(d.HeadSHA) + ")"
		}
		out = append(out, RepoReviewQueueItem{Repo: rec, Latest: &r, Mode: ReviewDelta,
			NewFindings: len(d.NewFindings), ResolvedFindings: len(d.ResolvedFindings), DepChanges: len(d.AddedDeps) + len(d.RemovedDeps),
			Reason: fmt.Sprintf("changed since the review of %s: %d new finding(s), %d resolved, %d dependency change(s)%s",
				short(r.HeadSHA), len(d.NewFindings), len(d.ResolvedFindings), len(d.AddedDeps)+len(d.RemovedDeps), code)})
	}
	return out, nil
}

func short(sha string) string { return sha[:min(len(sha), 12)] }

// cloneURL is the SSH URL of a repo ("" when unknown).
func cloneURL(r model.RepoRecord) string {
	if r.Host == "" || r.Owner == "" || r.Name == "" {
		return ""
	}
	return "git@" + r.Host + ":" + r.Owner + "/" + r.Name + ".git"
}

func (s *intelSvc) SubmitRepoReview(ctx context.Context, actor Actor, in RepoReviewInput) (*model.RepoReview, error) {
	if err := s.writesAllowed(); err != nil {
		return nil, err
	}
	repo := strings.TrimSpace(in.Repo)
	if repo == "" {
		return nil, invalid("repo", "required (owner/name)")
	}
	rec, err := s.d.Catalog.GetRepo(ctx, repo)
	if errors.Is(err, ErrNotFound) {
		return nil, invalid("repo", "unknown repo")
	}
	if err != nil {
		return nil, err
	}
	fe := fieldErrors{}
	head := strings.ToLower(strings.TrimSpace(in.HeadSHA))
	switch {
	case rec.LastHeadSHA == "":
		fe.add("repo", "never scanned: scan it first")
	case len(head) < minHeadPrefix || !strings.HasPrefix(rec.LastHeadSHA, head):
		fe.add("head_sha", fmt.Sprintf("must be the last scanned head %s (get_repo_review_context): review the current commit", rec.LastHeadSHA))
	}
	verdict := model.RepoVerdict(strings.ToLower(strings.TrimSpace(string(in.Verdict))))
	if !slices.Contains(repoVerdicts, verdict) {
		fe.add("verdict", "must be ok, watch or action-required")
	}
	if math.IsNaN(in.Score) || in.Score < 0 || in.Score > 100 {
		fe.add("score", "0 to 100")
	}
	summary := strings.TrimSpace(in.Summary)
	if n := len([]rune(summary)); n < minRationale || n > maxSummary {
		fe.add("summary", fmt.Sprintf("%d to %d characters", minRationale, maxSummary))
	}
	evidence := evidenceURLs(fe, in.Evidence)
	conf := checkConfidence(fe, in.Confidence)
	scope, issues := checkCode(fe, in.CodeScope, in.CodeIssues)
	prev, err := s.st.RepoReviews(ctx, repo, 1)
	if err != nil {
		return nil, err
	}
	if scope == model.CodeScopeDiff && len(prev) == 0 {
		fe.add("code_scope", "diff needs an earlier review: the first review reads the full repo")
	}
	if err := fe.err(); err != nil {
		return nil, err
	}
	sn, err := s.snapshot(ctx, repo)
	if err != nil {
		return nil, err
	}
	r := &model.RepoReview{
		Repo: repo, Branch: rec.LastRef, HeadSHA: rec.LastHeadSHA, Verdict: verdict, Score: in.Score, Summary: summary,
		Evidence: evidence, Confidence: conf, Deps: sn.deps, ReviewedBy: actorName(actor), ReviewedAt: s.now(),
		CodeScope: scope, CodeIssues: issues,
	}
	for _, f := range sn.open {
		r.Findings = append(r.Findings, f.ID)
	}
	slices.Sort(r.Findings)
	if len(prev) == 1 {
		r.BaseSHA = prev[0].HeadSHA
	}
	if err := s.st.SaveRepoReview(ctx, r); err != nil {
		return nil, err
	}
	s.audit(ctx, actor, "agent.repo_review.submit", "repo", repo, map[string]any{
		"review_id": r.ID, "head_sha": r.HeadSHA, "base_sha": r.BaseSHA, "verdict": string(verdict), "score": r.Score,
		"confidence": string(conf), "evidence": evidence, "code_scope": string(scope), "code_issues": len(issues),
	})
	return r, nil
}

const (
	maxCodeIssues    = 100
	maxCodeIssueText = 4000
)

var (
	cwePattern  = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	codeScopes  = []model.CodeScope{model.CodeScopeNone, model.CodeScopeFull, model.CodeScopeDiff}
	issueStates = []model.CodeIssueStatus{model.CodeIssueNew, model.CodeIssueOpen, model.CodeIssueResolved}
)

// checkCode validates the code part of a review and returns the issues
// cleaned up, worst first (resolved ones last).
func checkCode(fe fieldErrors, scope model.CodeScope, in []model.CodeIssue) (model.CodeScope, []model.CodeIssue) {
	scope = model.CodeScope(strings.ToLower(strings.TrimSpace(string(scope))))
	if scope == "" {
		scope = model.CodeScopeNone
	}
	if !slices.Contains(codeScopes, scope) {
		fe.add("code_scope", "must be none, full or diff")
	}
	if len(in) > 0 && scope == model.CodeScopeNone {
		fe.add("code_issues", "code issues need code_scope full or diff")
	}
	if len(in) > maxCodeIssues {
		fe.add("code_issues", fmt.Sprintf("at most %d", maxCodeIssues))
		return scope, nil
	}
	out := make([]model.CodeIssue, 0, len(in))
	for i, c := range in {
		at := func(f string) string { return fmt.Sprintf("code_issues[%d].%s", i, f) }
		c.Title, c.File, c.Detail, c.Fix = strings.TrimSpace(c.Title), strings.TrimSpace(c.File), strings.TrimSpace(c.Detail), strings.TrimSpace(c.Fix)
		c.CWE = strings.ToUpper(strings.TrimSpace(c.CWE))
		if n := len([]rune(c.Title)); n < 5 || n > 200 {
			fe.add(at("title"), "5 to 200 characters")
		}
		sev := model.ParseSeverity(string(c.Severity))
		if sev == model.SeverityUnknown && !strings.EqualFold(string(c.Severity), string(model.SeverityUnknown)) {
			fe.add(at("severity"), "CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN")
		}
		c.Severity = sev
		if c.File == "" || len(c.File) > 500 || strings.HasPrefix(c.File, "/") || slices.Contains(strings.Split(c.File, "/"), "..") {
			fe.add(at("file"), "a path relative to the repo root")
		}
		if c.Line < 0 {
			fe.add(at("line"), "0 (whole file) or a line number")
		}
		if c.CWE != "" && !cwePattern.MatchString(c.CWE) {
			fe.add(at("cwe"), "like CWE-89, or empty")
		}
		if c.Detail == "" || len([]rune(c.Detail)) > maxCodeIssueText {
			fe.add(at("detail"), fmt.Sprintf("1 to %d characters", maxCodeIssueText))
		}
		if len([]rune(c.Fix)) > maxCodeIssueText {
			fe.add(at("fix"), fmt.Sprintf("at most %d characters", maxCodeIssueText))
		}
		c.Status = model.CodeIssueStatus(strings.ToLower(strings.TrimSpace(string(c.Status))))
		if c.Status == "" {
			c.Status = model.CodeIssueNew
		}
		if !slices.Contains(issueStates, c.Status) {
			fe.add(at("status"), "new, open or resolved")
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b model.CodeIssue) int {
		if ra, rb := a.Status == model.CodeIssueResolved, b.Status == model.CodeIssueResolved; ra != rb {
			if ra {
				return 1
			}
			return -1
		}
		return b.Severity.Rank() - a.Severity.Rank()
	})
	return scope, out
}

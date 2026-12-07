package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

// Publishing agent repo reviews to GitHub issues: one issue per repo, opened
// by the first published review (or again when it was closed), then one
// comment per review. The token is the issues.auth profile's.

const (
	// maxIssueBody is GitHub's limit on an issue or comment body (characters).
	maxIssueBody = 65536
	// defaultIssueLabel is applied when issues.labels is empty.
	defaultIssueLabel = "heimdall-security"
)

// publishMu serialises publishing in this process, so two concurrent calls
// cannot both open an issue for the same repo.
var publishMu sync.Mutex

func (s *intelSvc) IssuesEnabled() bool {
	return s.d.Config != nil && strings.TrimSpace(s.d.Config.Issues.Auth) != "" && s.d.ProviderFor != nil
}

func (s *intelSvc) RepoIssue(ctx context.Context, repo string) (*model.RepoIssue, error) {
	i, err := s.st.GetRepoIssue(ctx, repo)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return i, err
}

func (s *intelSvc) PublishRepoReview(ctx context.Context, actor Actor, repo string) (*PublishedIssue, error) {
	if !s.IssuesEnabled() {
		return nil, fmt.Errorf("publishing reviews to GitHub issues (issues.auth): %w", ErrUnavailable)
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil, invalid("repo", "required (owner/name)")
	}
	rec, err := s.d.Catalog.GetRepo(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("repo %q: %w", repo, err)
	}
	repo = rec.FullName()
	publishMu.Lock()
	defer publishMu.Unlock()
	reviews, err := s.st.RepoReviews(ctx, repo, 1)
	if err != nil {
		return nil, err
	}
	if len(reviews) == 0 {
		return nil, fmt.Errorf("repo %q has no agent review to publish: %w", repo, ErrNotFound)
	}
	latest := reviews[0]
	prev, err := s.RepoIssue(ctx, repo)
	if err != nil {
		return nil, err
	}
	if prev != nil && prev.LastReviewID == latest.ID {
		return nil, fmt.Errorf("review %d of %s is already published to %s: %w", latest.ID, repo, prev.URL, ErrConflict)
	}
	tracker, err := s.issueTracker(ctx, rec)
	if err != nil {
		return nil, err
	}
	body := reviewIssueBody(*rec, latest, s.d.Config.Server.PublicURL)
	out := &PublishedIssue{}
	open := false
	if prev != nil {
		if open, err = tracker.IssueOpen(ctx, rec.Repo, prev.Number); err != nil {
			return nil, &UpstreamError{Err: err}
		}
	}
	if open {
		u, err := tracker.CommentIssue(ctx, rec.Repo, prev.Number, body)
		if err != nil {
			return nil, &UpstreamError{Err: err}
		}
		out.Issue, out.URL = model.RepoIssue{Repo: repo, Number: prev.Number, URL: prev.URL}, u
	} else {
		labels := s.d.Config.Issues.Labels
		if len(labels) == 0 {
			labels = []string{defaultIssueLabel}
		}
		n, u, err := tracker.CreateIssue(ctx, rec.Repo, reviewIssueTitle(latest), body, labels)
		if err != nil {
			return nil, &UpstreamError{Err: err}
		}
		out.Issue, out.URL, out.Created = model.RepoIssue{Repo: repo, Number: n, URL: u}, u, true
	}
	out.Issue.LastReviewID = latest.ID
	if err := s.st.SaveRepoIssue(ctx, &out.Issue); err != nil {
		// Posted on GitHub but not recorded: the next publish would post again.
		return nil, fmt.Errorf("posted to %s but could not record it: %w", out.URL, err)
	}
	s.audit(ctx, actor, "agent.repo_review.publish", "repo", repo, map[string]any{
		"review_id": latest.ID, "issue_number": out.Issue.Number, "url": out.URL, "created": out.Created,
	})
	return out, nil
}

// issueTracker builds the repo's provider with the issues auth profile, on
// the repo's own host (GitHub Enterprise base URL from its target).
func (s *intelSvc) issueTracker(ctx context.Context, rec *model.RepoRecord) (vcs.IssueTracker, error) {
	auth := strings.TrimSpace(s.d.Config.Issues.Auth)
	t := model.Target{Kind: model.TargetRepo, Provider: rec.Provider, Owner: rec.Owner, Name: rec.Name, Auth: auth, ListAuth: auth}
	spec, err := s.d.Catalog.GetTarget(ctx, rec.TargetID)
	switch {
	case err == nil:
		t.BaseURL = spec.Target.BaseURL
		if t.Provider == "" {
			t.Provider = spec.Target.Provider
		}
	case errors.Is(err, ErrNotFound) && (rec.Host == "" || strings.EqualFold(rec.Host, "github.com")):
		// target removed: github.com needs no base URL
	default:
		return nil, fmt.Errorf("target of %s: %w", rec.FullName(), err)
	}
	p, err := s.d.ProviderFor(ctx, t)
	if err != nil {
		return nil, &UpstreamError{Err: err}
	}
	tr, ok := p.(vcs.IssueTracker)
	if !ok {
		return nil, fmt.Errorf("provider %s cannot open issues: %w", p.Name(), ErrUnavailable)
	}
	return tr, nil
}

func verdictLabel(v model.RepoVerdict) string {
	switch v {
	case model.RepoVerdictOK:
		return "OK"
	case model.RepoVerdictWatch:
		return "Watch"
	case model.RepoVerdictActionRequired:
		return "Action required"
	}
	return string(v)
}

func reviewIssueTitle(r model.RepoReview) string {
	return fmt.Sprintf("Heimdall security review: %s, risk %.0f/100", verdictLabel(r.Verdict), r.Score)
}

// noMention keeps agent-written text from pinging users or teams.
var noMention = strings.NewReplacer("@", "@​")

// oneLine flattens text for a list item or table-like line.
func oneLine(s string) string { return strings.Join(strings.Fields(noMention.Replace(s)), " ") }

// block indents agent text under a list item (kept as Markdown).
func block(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(noMention.Replace(s)), "\n", "\n  ")
}

func cut(s string, n int) string {
	if n < 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// reviewIssueBody renders a review as Markdown, under GitHub's body limit:
// code issue details and fixes are shortened first, then the body is cut.
func reviewIssueBody(rec model.RepoRecord, r model.RepoReview, publicURL string) string {
	var body string
	for _, limit := range []int{-1, 1000, 300, 0} {
		if body = renderReviewIssue(rec, r, publicURL, limit); utf8.RuneCountInString(body) <= maxIssueBody {
			return body
		}
	}
	const note = "\n\n_(truncated: see Heimdall for the full review)_"
	return string([]rune(body)[:maxIssueBody-utf8.RuneCountInString(note)]) + note
}

// renderReviewIssue renders r; textLimit caps each code issue detail and fix
// (-1 = no cap, 0 = omit them).
func renderReviewIssue(rec model.RepoRecord, r model.RepoReview, publicURL string, textLimit int) string {
	web := strings.TrimSuffix(rec.HTMLURL, "/")
	var b strings.Builder
	commit := "`" + short(r.HeadSHA) + "`"
	if web != "" && r.HeadSHA != "" {
		commit = "[" + commit + "](" + web + "/commit/" + r.HeadSHA + ")"
	}
	fmt.Fprintf(&b, "**Verdict:** %s · **Risk:** %.0f/100 · **Confidence:** %s · **Commit:** %s",
		verdictLabel(r.Verdict), r.Score, r.Confidence, commit)
	if r.Branch != "" {
		fmt.Fprintf(&b, " on `%s`", r.Branch)
	}
	fmt.Fprintf(&b, " · reviewed by %s, %s\n\n", oneLine(r.ReviewedBy), r.ReviewedAt.UTC().Format("2006-01-02 15:04 UTC"))
	b.WriteString("> [!NOTE]\n> AI review, unverified: an agent wrote this from Heimdall's findings")
	if r.CodeScope == model.CodeScopeFull || r.CodeScope == model.CodeScopeDiff {
		b.WriteString(" and the code")
	}
	b.WriteString(". Check before acting.\n\n")
	b.WriteString("### Summary\n\n")
	b.WriteString(strings.TrimSpace(noMention.Replace(r.Summary)))
	b.WriteString("\n")
	if len(r.CodeIssues) > 0 {
		b.WriteString("\n### Code issues\n\n")
		for _, c := range r.CodeIssues {
			fmt.Fprintf(&b, "- **%s** %s", c.Severity, oneLine(c.Title))
			if c.Status != "" {
				fmt.Fprintf(&b, " _(%s)_", c.Status)
			}
			b.WriteString("\n")
			if c.File != "" {
				loc := c.File
				if c.Line > 0 {
					loc += ":" + strconv.Itoa(c.Line)
				}
				loc = "`" + strings.ReplaceAll(loc, "`", "") + "`"
				if web != "" && r.HeadSHA != "" {
					u := web + "/blob/" + r.HeadSHA + "/" + escapePath(c.File)
					if c.Line > 0 {
						u += "#L" + strconv.Itoa(c.Line)
					}
					loc = "[" + loc + "](" + u + ")"
				}
				b.WriteString("  - Location: " + loc + "\n")
			}
			if c.CWE != "" {
				b.WriteString("  - " + oneLine(c.CWE) + "\n")
			}
			if textLimit != 0 {
				if d := strings.TrimSpace(c.Detail); d != "" {
					b.WriteString("  - Detail: " + block(cut(d, textLimit)) + "\n")
				}
				if f := strings.TrimSpace(c.Fix); f != "" {
					b.WriteString("  - Fix: " + block(cut(f, textLimit)) + "\n")
				}
			}
		}
	}
	if len(r.Evidence) > 0 {
		b.WriteString("\n### Evidence\n\n")
		for _, e := range r.Evidence {
			b.WriteString("- " + e + "\n")
		}
	}
	if p := strings.TrimSuffix(strings.TrimSpace(publicURL), "/"); p != "" {
		fmt.Fprintf(&b, "\n---\n[Open %s in Heimdall](%s/#/repos/%s/%s)\n", rec.FullName(), p,
			url.PathEscape(rec.Owner), url.PathEscape(rec.Name))
	}
	return b.String()
}

func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

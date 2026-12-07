package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/hungnm98/heimdall-cve/internal/auth"
	"github.com/hungnm98/heimdall-cve/internal/httpx"
	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

// Issues use the read credentials (the target's auth profile), which must be
// a token or app (fine-grained token: Issues read and write).

var _ vcs.IssueTracker = (*Provider)(nil)

func (p *Provider) issueToken(r model.Repo) (auth.TokenSource, error) {
	if err := p.checkRepo(r); err != nil {
		return nil, err
	}
	if p.readToken == nil {
		return nil, fmt.Errorf("github: issues need token or app credentials: %w", vcs.ErrUnsupported)
	}
	return p.readToken, nil
}

// postJSON sends an authenticated POST and decodes a 2xx response into out.
// Creating issues and comments is not idempotent, so the request is never
// replayed (no retry on 5xx or rate limits: the caller can try again).
func (p *Provider) postJSON(ctx context.Context, ts auth.TokenSource, owner, u string, in, out any) error {
	tok, err := ts.Token(ctx, owner)
	if err != nil {
		return fmt.Errorf("github: %w", err)
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.GetBody = nil // not replayable: see above
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", acceptJSON)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("github: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("github: %w", &httpx.StatusError{Method: http.MethodPost, URL: req.URL.Redacted(), Code: resp.StatusCode, Body: string(snippet)})
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("github: POST %s: decode: %w", req.URL.Redacted(), err)
	}
	return nil
}

// CreateIssue implements vcs.IssueTracker. GitHub silently drops labels the
// token may not apply (no push access).
func (p *Provider) CreateIssue(ctx context.Context, r model.Repo, title, body string, labels []string) (int, string, error) {
	ts, err := p.issueToken(r)
	if err != nil {
		return 0, "", err
	}
	in := map[string]any{"title": title, "body": body}
	if len(labels) > 0 {
		in["labels"] = labels
	}
	var out struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := p.postJSON(ctx, ts, r.Owner, p.repoURL(r.Owner, r.Name, "issues"), in, &out); err != nil {
		return 0, "", fmt.Errorf("create issue on %s: %w", r.FullName(), err)
	}
	if out.Number <= 0 {
		return 0, "", fmt.Errorf("create issue on %s: github returned no issue number", r.FullName())
	}
	return out.Number, out.HTMLURL, nil
}

// CommentIssue implements vcs.IssueTracker.
func (p *Provider) CommentIssue(ctx context.Context, r model.Repo, number int, body string) (string, error) {
	ts, err := p.issueToken(r)
	if err != nil {
		return "", err
	}
	var out struct {
		HTMLURL string `json:"html_url"`
	}
	u := p.repoURL(r.Owner, r.Name, "issues", strconv.Itoa(number), "comments")
	if err := p.postJSON(ctx, ts, r.Owner, u, map[string]string{"body": body}, &out); err != nil {
		return "", fmt.Errorf("comment on %s#%d: %w", r.FullName(), number, err)
	}
	return out.HTMLURL, nil
}

// IssueOpen implements vcs.IssueTracker. A deleted or transferred issue
// (404, 410) counts as not open.
func (p *Provider) IssueOpen(ctx context.Context, r model.Repo, number int) (bool, error) {
	ts, err := p.issueToken(r)
	if err != nil {
		return false, err
	}
	var out struct {
		State string `json:"state"`
	}
	_, err = p.getJSON(ctx, ts, r.Owner, p.repoURL(r.Owner, r.Name, "issues", strconv.Itoa(number)), &out)
	var se *httpx.StatusError
	switch {
	case errors.Is(err, vcs.ErrNotFound), errors.As(err, &se) && se.Code == http.StatusGone:
		return false, nil
	case err != nil:
		return false, fmt.Errorf("issue %s#%d: %w", r.FullName(), number, err)
	}
	return out.State == "open", nil
}

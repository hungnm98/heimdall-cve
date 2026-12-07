package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/plugin"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

func TestIssues(t *testing.T) {
	var posts atomic.Int32
	var created map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken || r.Header.Get("X-GitHub-Api-Version") != apiVersion {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/api/issues":
			posts.Add(1)
			if r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&created)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":12,"html_url":"https://github.com/acme/api/issues/12","state":"open"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/api/issues/12/comments":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["body"] != "again" {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1,"html_url":"https://github.com/acme/api/issues/12#issuecomment-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/api/issues/13/comments":
			posts.Add(1)
			http.Error(w, `{"message":"Server Error"}`, http.StatusBadGateway)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/api/issues/12":
			_, _ = w.Write([]byte(`{"number":12,"state":"open"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/api/issues/13":
			_, _ = w.Write([]byte(`{"number":13,"state":"closed"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/api/issues/14":
			http.Error(w, `{"message":"This issue was deleted"}`, http.StatusGone)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/api/issues/15":
			http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	creds := tokenCreds{"token"}
	p := newProvider(t, plugin.Config{"base_url": srv.URL}, vcs.Credentials{Read: creds, List: creds})
	ctx := context.Background()
	repo := model.Repo{Owner: "acme", Name: "api"}

	n, u, err := p.CreateIssue(ctx, repo, "Heimdall security review", "body", []string{"heimdall-security"})
	if err != nil || n != 12 || u != "https://github.com/acme/api/issues/12" {
		t.Fatalf("CreateIssue = %d, %q, %v", n, u, err)
	}
	if created["title"] != "Heimdall security review" || created["body"] != "body" || len(created["labels"].([]any)) != 1 {
		t.Fatalf("create payload = %v", created)
	}
	cu, err := p.CommentIssue(ctx, repo, 12, "again")
	if err != nil || !strings.HasSuffix(cu, "#issuecomment-1") {
		t.Fatalf("CommentIssue = %q, %v", cu, err)
	}
	for num, want := range map[int]bool{12: true, 13: false, 14: false, 99: false} {
		if open, err := p.IssueOpen(ctx, repo, num); err != nil || open != want {
			t.Fatalf("IssueOpen(%d) = %v, %v; want %v", num, open, err, want)
		}
	}
	if _, err := p.IssueOpen(ctx, repo, 15); err == nil {
		t.Fatal("IssueOpen on 403: want error")
	}

	// A failed POST is not replayed (it may have been applied) and the
	// error never carries the token.
	before := posts.Load()
	_, err = p.CommentIssue(ctx, repo, 13, "x")
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("CommentIssue 502: %v", err)
	}
	if got := posts.Load() - before; got != 1 {
		t.Fatalf("POST sent %d times, want 1", got)
	}
	if _, _, err := p.CreateIssue(ctx, model.Repo{Owner: "acme", Name: "../x"}, "t", "b", nil); err == nil {
		t.Fatal("invalid repo name accepted")
	}
}

func TestIssuesNeedToken(t *testing.T) {
	needGit(t)
	p := newProvider(t, plugin.Config{}, vcs.Credentials{Read: sshCreds{}, List: tokenCreds{"token"}})
	_, _, err := p.CreateIssue(context.Background(), model.Repo{Owner: "acme", Name: "api"}, "t", "b", nil)
	if !errors.Is(err, vcs.ErrUnsupported) {
		t.Fatalf("CreateIssue with SSH creds: %v", err)
	}
}

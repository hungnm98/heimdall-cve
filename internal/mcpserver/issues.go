package mcpserver

import (
	"context"

	"github.com/hungnm98/heimdall-cve/internal/service"
)

type publishReviewIn struct {
	Repo string `json:"repo" jsonschema:"owner/name"`
}

func (s *Server) addIssueTools() {
	addTool(s, "publish_repo_review", "Post the latest review of a repo (submit_repo_review) to the repo's GitHub issue, where the repo's whole team can see it: the first call opens the issue, later reviews are added as comments (a closed issue is opened again). Only publish a review you are confident in; each review is posted once (needs config mcp.allow_issues and issues.auth). Returns the issue number, the URL posted and whether the issue was created.", s.publishRepoReview)
}

func (s *Server) publishRepoReview(ctx context.Context, actor service.Actor, in publishReviewIn) (any, error) {
	if s.opts.Config == nil || !s.opts.Config.MCP.AllowIssues {
		return nil, disabledError("publish_repo_review")
	}
	if s.svcs.Intel == nil {
		return nil, errNoIntel
	}
	p, err := s.svcs.Intel.PublishRepoReview(ctx, actor, in.Repo)
	if err != nil {
		return nil, err
	}
	return map[string]any{"number": p.Issue.Number, "url": p.URL, "created": p.Created}, nil
}

package api

import (
	"fmt"
	"net/http"

	"github.com/hungnm98/heimdall-cve/internal/service"
)

type repoIssuePublishedDTO struct {
	Number  int    `json:"number"`
	URL     string `json:"url"`
	Created bool   `json:"created"`
}

// publishRepoReview posts the latest agent review of a repo to its GitHub
// issue (503 without issues.auth, 409 when already posted, 502 when GitHub refuses).
func (h *handler) publishRepoReview(w http.ResponseWriter, r *http.Request) {
	if h.s.Intel == nil {
		h.writeError(w, r, fmt.Errorf("agent intelligence is not available with this store: %w", service.ErrNotFound))
		return
	}
	p, err := h.s.Intel.PublishRepoReview(r.Context(), actorFrom(r.Context()), r.PathValue("owner")+"/"+r.PathValue("name"))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, repoIssuePublishedDTO{Number: p.Issue.Number, URL: p.URL, Created: p.Created})
}

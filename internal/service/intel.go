package service

import (
	"context"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

// ---- AI-agent workflow (MCP) ----
//
// Contract frozen in Phase 3; implementations need a store implementing
// store.Intel (memstore, postgres) and are exposed by internal/mcpserver.

// QueueItem is a library an agent should analyze next.
type QueueItem struct {
	Usage        model.PackageUsage
	LastAnalysis *model.LibraryAnalysis // nil = never analyzed
	OpenFindings int
	Reason       string  // e.g. "never analyzed; direct in 3 repos"
	Score        float64 // higher = analyze first
}

// AdvisoryInput is an agent-submitted vulnerability.
type AdvisoryInput struct {
	OSV        []byte   // an OSV record (JSON); id must not collide with public prefixes unless it is an alias
	Evidence   []string // https URLs, at least one
	Confidence model.Confidence
}

// AnalysisInput is an agent's assessment of a library.
type AnalysisInput struct {
	Ecosystem          model.Ecosystem
	Name               string
	Version            string
	Verdict            model.Verdict
	Summary            string
	Evidence           []string // https URLs, at least one
	RecommendedVersion string
	Confidence         model.Confidence
}

// TriageFilter selects the triage queue. Zero fields take the defaults.
type TriageFilter struct {
	MinSeverity model.Severity // default HIGH; KEV and malicious findings are included at any severity
	Repo        string
	KEVOnly     bool
	Limit       int
	StaleAfter  time.Duration // an assessment older than this is redone (default DefaultStaleAfter)
}

// TriageItem is a finding an agent should assess next. A repo-agnostic item
// stands for every open finding of the same advisory on the same package
// version: one assessment covers all of Repos.
type TriageItem struct {
	Finding        model.Finding            // the highest-priority finding of the group; submit with its ID
	Repos          []string                 // repos the item covers, sorted
	LastAssessment *model.FindingAssessment // nil = never assessed
	Reason         string
}

// AssessmentInput is an agent's triage of a finding. The key (advisory,
// package version, repo) and the inputs hash come from the finding itself.
type AssessmentInput struct {
	FindingID  string
	Decision   model.Decision
	Score      float64  // 0-100, urgency
	Rationale  string   // at most 4000 characters
	Evidence   []string // https URLs; at least one unless the rationale has 20+ characters
	Confidence model.Confidence
	// RepoSpecific scopes the assessment to the finding's repo (the decision
	// depends on that repo's code, e.g. the vulnerable function is not
	// reachable there); otherwise it applies to every repo.
	RepoSpecific bool
}

// AssessmentStatus is the assessment that applies to a finding. Fresh means
// the finding facts the agent saw are unchanged and it is not older than
// the stale-after period: there is nothing to re-assess.
type AssessmentStatus struct {
	Assessment model.FindingAssessment
	Fresh      bool
}

// Intel serves inventory and agent intelligence.
type Intel interface {
	// Inventory lists what the last scans found in use.
	Inventory(ctx context.Context, f store.InventoryFilter) ([]model.InventoryItem, error)
	// AnalysisQueue ranks libraries to analyze: never analyzed or older than
	// staleAfter first, then direct dependencies, wide usage and open findings.
	AnalysisQueue(ctx context.Context, limit int, staleAfter time.Duration) ([]QueueItem, error)
	// SubmitAdvisory validates and stores an agent advisory (always
	// Sources=[agent], Verified=false). Needs writes enabled (ErrForbidden otherwise).
	SubmitAdvisory(ctx context.Context, actor Actor, in AdvisoryInput) (*model.AgentAdvisory, error)
	// SubmitAnalysis validates and stores an analysis. Needs writes enabled.
	SubmitAnalysis(ctx context.Context, actor Actor, in AnalysisInput) (*model.LibraryAnalysis, error)
	// Analyses returns the analysis history of a library, newest first.
	Analyses(ctx context.Context, eco model.Ecosystem, name string, limit int) ([]model.LibraryAnalysis, error)

	// TriageQueue lists open dependency findings at or above f.MinSeverity
	// (or in KEV, or malicious) without a fresh assessment, highest
	// Finding.Priority first, one item per advisory and package version
	// unless a repo-specific assessment splits a repo off.
	TriageQueue(ctx context.Context, f TriageFilter) ([]TriageItem, error)
	// SubmitAssessment validates and stores an agent triage of a dependency
	// finding. It never changes the finding. Needs writes enabled.
	SubmitAssessment(ctx context.Context, actor Actor, in AssessmentInput) (*model.FindingAssessment, error)
	// Assessments returns the assessments that apply to a finding
	// (repo-agnostic and for its repo), newest first.
	Assessments(ctx context.Context, findingID string, limit int) ([]model.FindingAssessment, error)
	// LatestAssessments returns, per finding ID, the assessment that applies
	// (the repo-specific one wins over the repo-agnostic one). Findings
	// never assessed, or not dependency findings, are absent.
	// staleAfter <= 0 means DefaultStaleAfter.
	LatestAssessments(ctx context.Context, findings []model.Finding, staleAfter time.Duration) (map[string]AssessmentStatus, error)

	// RepoReviewQueue lists repos to review next, most at risk first:
	// scanned repos never reviewed (only those with open findings unless
	// includeClean), and reviewed repos whose findings or direct
	// dependencies changed since. A head that moved without such a change
	// needs no new review.
	RepoReviewQueue(ctx context.Context, limit int, includeClean bool) ([]RepoReviewQueueItem, error)
	// RepoReviewContext is what an agent needs to review a repo: the previous
	// reviews and, when there is one, only what changed since the latest.
	RepoReviewContext(ctx context.Context, repo string, historyLimit int) (*RepoReviewContext, error)
	// SubmitRepoReview validates and stores an agent review of the repo's
	// last scanned head (HeadSHA must match it). Needs writes enabled.
	SubmitRepoReview(ctx context.Context, actor Actor, in RepoReviewInput) (*model.RepoReview, error)
	// LatestRepoReviews returns the newest review per repo, for repos that have one.
	LatestRepoReviews(ctx context.Context, repos []string) (map[string]model.RepoReview, error)
	// IssuesEnabled reports whether reviews can be published to GitHub
	// issues (config issues.auth).
	IssuesEnabled() bool
	// RepoIssue returns the GitHub issue kept for repo, nil if none.
	RepoIssue(ctx context.Context, repo string) (*model.RepoIssue, error)
	// PublishRepoReview posts the latest review of repo to its GitHub issue:
	// opens it the first time (or when it was closed), else adds a comment.
	// ErrUnavailable when issues are not configured, ErrNotFound without a
	// review, ErrConflict when the latest review is already posted,
	// UpstreamError when GitHub refuses.
	PublishRepoReview(ctx context.Context, actor Actor, repo string) (*PublishedIssue, error)
}

// PublishedIssue is the result of PublishRepoReview.
type PublishedIssue struct {
	Issue   model.RepoIssue
	URL     string // the issue, or the comment just added
	Created bool   // the issue was opened now
}

// RepoReviewInput is an agent's security review of a repo at its last
// scanned head. Branch, base, findings and dependencies come from Heimdall.
type RepoReviewInput struct {
	Repo       string
	HeadSHA    string // the head the agent reviewed: full SHA or a prefix of 7+ characters
	Verdict    model.RepoVerdict
	Score      float64 // 0-100, risk
	Summary    string  // 20 to 4000 characters
	Evidence   []string
	Confidence model.Confidence
	// CodeScope is the code read: none, full (first review / whole repo)
	// or diff (only the change since the latest review). CodeIssues are
	// the issues found, with Status relative to the latest review.
	CodeScope  model.CodeScope
	CodeIssues []model.CodeIssue
}

// RepoReviewMode says how much of a repo an agent has to look at.
type RepoReviewMode string

const (
	ReviewFull  RepoReviewMode = "full"  // never reviewed: look at everything
	ReviewDelta RepoReviewMode = "delta" // reviewed before: look at Delta only
	ReviewFresh RepoReviewMode = "fresh" // nothing changed since the latest review
)

// RepoDelta is what changed in a repo since a review.
type RepoDelta struct {
	CodeChanged      bool            // the head moved: the code diff SinceSHA..HeadSHA is to review
	SinceSHA         string          // the reviewed head
	HeadSHA          string          // the current head
	NewFindings      []model.Finding // open now and not when reviewed, worst first
	ResolvedFindings []string        // IDs open when reviewed and no longer open
	AddedDeps        []string        // direct dependencies ("ecosystem/name@version")
	RemovedDeps      []string
	CompareURL       string // code diff of SinceSHA..HeadSHA on the forge, when known
}

// Empty reports a delta with no finding, dependency or code change.
func (d RepoDelta) Empty() bool {
	return !d.CodeChanged && len(d.NewFindings) == 0 && len(d.ResolvedFindings) == 0 && len(d.AddedDeps) == 0 && len(d.RemovedDeps) == 0
}

// RepoReviewContext is a repo as an agent should review it.
type RepoReviewContext struct {
	Repo model.RepoRecord
	// CloneURL is where to fetch the code (SSH); check out Repo.LastHeadSHA.
	CloneURL string
	Mode     RepoReviewMode
	Latest   *model.RepoReview  // nil when never reviewed
	History  []model.RepoReview // reviews before Latest, newest first
	Delta    *RepoDelta         // since Latest; nil when never reviewed
	// Full review only: the open primary-branch findings (worst first,
	// capped) and the number of direct dependencies.
	OpenFindings []model.Finding
	OpenTotal    int
	DirectDeps   int
}

// RepoReviewQueueItem is a repo an agent should review next.
type RepoReviewQueueItem struct {
	Repo   model.RepoRecord // with its open counts
	Latest *model.RepoReview
	Mode   RepoReviewMode // full or delta
	// Delta sizes (Mode delta).
	NewFindings, ResolvedFindings, DepChanges int
	Reason                                    string
}

// MessageInput is a notification an agent sends to the team.
type MessageInput struct {
	Title    string
	Body     string
	Severity model.Severity
	Refs     []string // finding ids, advisory ids or URLs
}

// Messenger lets agents notify people through the configured notifiers.
type Messenger interface {
	// NotifyUser sends ev unless an identical message (title+body+refs) was
	// already sent (sent=false) or the daily limit is reached
	// (ErrRateLimited). Needs notify enabled (ErrForbidden otherwise).
	NotifyUser(ctx context.Context, actor Actor, in MessageInput) (sent bool, err error)
}

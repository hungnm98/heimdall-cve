// Package service is the application layer shared by the REST API, the MCP
// server and the CLI. Entry points stay thin: parse input, call a service,
// render output. Every write takes an Actor and is audited by the service.
//
// Phase 0b freezes these interfaces; implementations (backed by store.Store +
// store.Catalog, jobs.Backend and core.Scanner) land in Phase 1 track E1.
package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
)

// Errors mapped by entry points (HTTP: 400, 404, 409, 409, 503).
var (
	ErrNotFound    = store.ErrNotFound
	ErrConflict    = store.ErrConflict
	ErrReadOnly    = errors.New("read-only: defined in the config file")
	ErrUnavailable = errors.New("unavailable")
	ErrForbidden   = errors.New("forbidden: disabled by configuration")
	ErrRateLimited = errors.New("rate limited")
	// ErrInvalidToken: unknown, expired or revoked MCP token.
	ErrInvalidToken = errors.New("invalid or expired token")
)

// ValidationError lists invalid input fields (HTTP 400 with field details).
type ValidationError struct {
	Fields map[string]string // field → message
}

func (e *ValidationError) Error() string {
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %s", k, e.Fields[k]))
	}
	return "invalid input: " + strings.Join(parts, "; ")
}

// Actor identifies who performs a write, for the audit log.
type Actor string

// Page is one page of a keyset-paginated list.
type Page[T any] struct {
	Items      []T
	NextCursor string // empty on the last page
}

// Services bundles every service.
type Services struct {
	Dashboard    Dashboard
	Targets      Targets
	AuthProfiles AuthProfiles
	Repos        Repos
	Findings     Findings
	Runs         Runs
	Jobs         Jobs
	System       System
	MCPTokens    MCPTokens
	Channels     NotificationChannels
	Intel        Intel     // nil when the store has no store.Intel
	Messenger    Messenger // nil when the store has no store.Intel
}

// ---- dashboard ----

// Dashboard summarises the current state.
type Dashboard interface {
	Summary(ctx context.Context, trendRuns int) (*DashboardSummary, error)
}

// DashboardSummary feeds the dashboard page.
type DashboardSummary struct {
	OpenBySeverity   map[model.Severity]int
	OpenKEV          int
	OpenMalicious    int
	Repos            int
	Trend            []model.ScanRun      // newest last, with Stats
	TopFindings      []model.Finding      // highest priority open findings
	EOLRuntimes      []EOLRuntime         // one per repo, runtime and version
	UnhealthySources []model.SourceHealth // from the latest run
	ActiveJobs       []model.Job
	LastRun          *model.ScanRun
}

// EOLRuntime is an end-of-life (or soon) runtime of a repo. A version
// declared in several files (Gemfile, Dockerfile, .ruby-version...) is listed once.
type EOLRuntime struct {
	Repo string
	model.RuntimeStatus
}

// ---- targets ----

// TargetInput is the writable part of a target.
type TargetInput struct {
	Kind     model.TargetKind
	Provider string // default github
	BaseURL  string
	Owner    string // org/user login (kind org/user)
	URL      string // repo URL (kind repo)
	Branch   string
	Auth     string
	ListAuth string // default Auth
	Repos    []string
	Filter   model.RepoFilter
	Schedule string // cron; "" = manual
	// Branches are extra branches (names or globs) scanned besides Branch.
	Branches    []string
	MaxBranches int    // 0 = default cap
	Poll        string // cron for "rescan what moved" checks; "" = off
	Enabled     bool
}

// Targets manages what is scanned. Config-origin targets return ErrReadOnly on write.
type Targets interface {
	List(ctx context.Context) ([]model.TargetSpec, error)
	Get(ctx context.Context, id int64) (*model.TargetSpec, error)
	Create(ctx context.Context, actor Actor, in TargetInput) (*model.TargetSpec, error)
	Update(ctx context.Context, actor Actor, id int64, in TargetInput) (*model.TargetSpec, error)
	Delete(ctx context.Context, actor Actor, id int64) error
	// Preview lists the repos the input would scan, without saving anything.
	Preview(ctx context.Context, in TargetInput) ([]model.Repo, error)
}

// ---- auth profiles ----

// AuthProfileInput is the writable part of a profile. Secret is write-only:
// nil keeps the current secret, a value replaces it (sealed before storage).
type AuthProfileInput struct {
	Name       string
	Type       string         // token | app | ssh
	Options    map[string]any // non-secret options (app_id, known_hosts, base_url...)
	Secret     *string
	SecretKind string // token | private_key | ssh_key
}

// ConnectionTest is the result of testing a profile against its provider.
type ConnectionTest struct {
	OK      bool
	Message string // e.g. "authenticated as app heimdall, 42 repos visible"
}

// AuthProfiles manages credentials. Secrets never leave the service in clear.
type AuthProfiles interface {
	List(ctx context.Context) ([]model.AuthProfile, error)
	Create(ctx context.Context, actor Actor, in AuthProfileInput) (*model.AuthProfile, error)
	Update(ctx context.Context, actor Actor, name string, in AuthProfileInput) (*model.AuthProfile, error)
	Delete(ctx context.Context, actor Actor, name string) error
	Test(ctx context.Context, name string) (*ConnectionTest, error)
	// SecretsEnabled reports whether a master key is configured (UI hides secret inputs otherwise).
	SecretsEnabled() bool
}

// ---- repos ----

// RepoDetail is everything about one repo.
type RepoDetail struct {
	Record model.RepoRecord
	Branch string // the branch shown: "" = primary branch
	// ConfigBranch is the target's branch_overrides branch for this repo
	// (used when Record.ScanBranch is empty); "" = none.
	ConfigBranch string
	Branches     []BranchStatus  // every scanned branch, primary first
	Findings     []model.Finding // open on Branch, worst first
	Runtimes     []model.RuntimeStatus
	UpgradePlan  []model.UpgradeItem
}

// BranchStatus is one scanned branch of a repo.
type BranchStatus struct {
	Name           string // the branch (ref) name
	Primary        bool   // the target branch or default branch (findings Branch "")
	HeadSHA        string
	ScannedAt      time.Time
	OpenBySeverity map[model.Severity]int
}

// Repos reads the cached repo list.
type Repos interface {
	List(ctx context.Context, f store.RepoFilter) (*Page[model.RepoRecord], error)
	// Get returns a repo's open findings on branch ("" = primary branch).
	Get(ctx context.Context, fullName, branch string) (*RepoDetail, error)
	// SearchBranches lists the repo's branches containing q (case-insensitive),
	// sorted, at most limit.
	SearchBranches(ctx context.Context, fullName, q string, limit int) ([]string, error)
	// SetScanBranch sets the primary branch scanned for the repo ("" = back
	// to the target's choice). A branch the repo lacks is skipped at scan time.
	SetScanBranch(ctx context.Context, actor Actor, fullName, branch string) (*model.RepoRecord, error)
}

// ---- findings ----

// FindingDetail is a finding with its suppression, if any.
type FindingDetail struct {
	Finding     model.Finding
	Suppression *model.Suppression
}

// Findings reads and triages findings.
type Findings interface {
	List(ctx context.Context, f store.FindingFilter) (*Page[model.Finding], error)
	// Groups lists the findings matching f aggregated by advisory; f.Sort is a store.GroupSort.
	Groups(ctx context.Context, f store.FindingFilter) (*Page[store.FindingGroup], error)
	Get(ctx context.Context, id string) (*FindingDetail, error)
	// Suppress requires a non-empty reason and a future expiry (max 1 year).
	Suppress(ctx context.Context, actor Actor, id, reason string, expiresAt time.Time) error
	Unsuppress(ctx context.Context, actor Actor, id string) error
}

// ---- runs ----

// Runs reads scan history.
type Runs interface {
	List(ctx context.Context, beforeID int64, limit int) (*Page[model.ScanRun], error)
	Get(ctx context.Context, id int64) (*model.ScanRun, error)
	// Diff compares two runs; against = 0 means the run before id.
	Diff(ctx context.Context, id, against int64) (*model.Diff, error)
}

// ---- jobs ----

// JobRequest asks for a scan. Exactly one scope: TargetID, RepoURL (ad-hoc
// repo with AuthProfile), or neither (= every enabled target).
type JobRequest struct {
	TargetID    *int64
	Repo        string // optional "owner/name" within TargetID
	RepoURL     string
	Branch      string
	AuthProfile string
	Force       bool
	Trigger     model.JobTrigger
}

// Jobs triggers and follows scans.
type Jobs interface {
	// Trigger creates (or returns the already active) job for the scope and enqueues it.
	Trigger(ctx context.Context, actor Actor, req JobRequest) (job *model.Job, created bool, err error)
	List(ctx context.Context, f store.JobFilter) (*Page[model.Job], error)
	Get(ctx context.Context, id int64) (*model.Job, error)
	Cancel(ctx context.Context, actor Actor, id int64) error
	// Events returns progress after afterID; the API turns it into SSE.
	Events(ctx context.Context, id, afterID int64, limit int) ([]model.JobEvent, error)
}

// ---- system ----

// SourceStatus describes a configured source.
type SourceStatus struct {
	Name     string
	Kinds    []string // vuln-source, runtime-source...
	Healthy  bool
	Error    string
	LastSeen *time.Time // last run that used it
}

// NotifierStatus describes a configured notifier.
type NotifierStatus struct {
	Name string
	Type string
}

// System exposes configuration state and the audit log.
type System interface {
	Sources(ctx context.Context) ([]SourceStatus, error)
	Notifiers(ctx context.Context) ([]NotifierStatus, error)
	TestNotifier(ctx context.Context, actor Actor, name string) error
	Audit(ctx context.Context, beforeID int64, limit int) (*Page[model.AuditEntry], error)
}

// ---- MCP tokens ----

// MCPTokens manages the bearer tokens of the MCP HTTP transport.
type MCPTokens interface {
	List(ctx context.Context) ([]model.MCPToken, error)
	// Create returns the stored token and the token itself, which is never
	// shown again.
	Create(ctx context.Context, actor Actor, in MCPTokenInput) (*model.MCPToken, string, error)
	// Revoke keeps the token listed (status revoked); ErrConflict if already revoked.
	Revoke(ctx context.Context, actor Actor, id int64) (*model.MCPToken, error)
	// Delete removes the token for good.
	Delete(ctx context.Context, actor Actor, id int64) error
	// Authenticate returns the token's record, or ErrInvalidToken (unknown,
	// expired or revoked). Results are cached in memory for a few seconds.
	Authenticate(ctx context.Context, token string) (*model.MCPToken, error)
}

// ---- notification channels ----

// NotificationChannels manages the notifiers added in the web UI. Writes need
// the secret store (ErrUnavailable without a master key).
type NotificationChannels interface {
	List(ctx context.Context) ([]model.NotificationChannel, error)
	Create(ctx context.Context, actor Actor, in NotificationChannelInput) (*model.NotificationChannel, error)
	Update(ctx context.Context, actor Actor, id int64, in NotificationChannelInput) (*model.NotificationChannel, error)
	Delete(ctx context.Context, actor Actor, id int64) error
	// Test sends a test message, even when the channel is disabled.
	Test(ctx context.Context, actor Actor, id int64) error
}

// NotificationChannelInput creates or updates a channel. WebhookURL is
// required on create; empty on update keeps the current one.
type NotificationChannelInput struct {
	Name         string
	Type         string
	WebhookURL   string
	ChannelLabel string
	Events       []model.EventType
	Enabled      bool
}

// MCPTokenInput creates a token valid for ExpiresInDays (1 to 365) days.
type MCPTokenInput struct {
	Name          string
	ExpiresInDays int
}

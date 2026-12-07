package model

import "time"

// Origin says who owns a record. Records from the config file are read-only
// in the UI; edit the file instead.
type Origin string

const (
	OriginConfig Origin = "config"
	OriginUI     Origin = "ui"
)

// TargetSpec is a stored target: what to scan, with which credentials, how often.
type TargetSpec struct {
	ID int64
	Target
	Schedule string // cron expression; empty = manual only
	// Poll is a cron expression for a cheap check: resolve each repo's
	// branches and rescan only those whose commit moved. Empty = off.
	Poll       string
	NextPollAt *time.Time
	Enabled    bool
	Origin     Origin
	NextRunAt  *time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// AuthProfile is a stored credential profile. Options never hold secret
// values; the secret itself is sealed in the secret store (SecretID) or
// referenced by env/file in Options (config-origin profiles).
type AuthProfile struct {
	ID                int64
	Name              string
	Type              string // token | app | ssh
	Options           map[string]any
	SecretID          *int64
	SecretFingerprint string
	Origin            Origin
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// RepoRecord is a cached repo listing: the UI and incremental scans read it
// instead of listing orgs on every request.
type RepoRecord struct {
	Repo
	TargetID      int64
	LastListedAt  time.Time
	LastHeadSHA   string
	LastRef       string // primary branch of LastHeadSHA ("" before it was recorded)
	LastScannedAt *time.Time
	// ScanBranch is the primary branch chosen for this repo in the web app
	// ("" = target branch_overrides, else Ref). Missing branches are skipped.
	ScanBranch string
	// OpenBySeverity and OpenKEV count the open primary-branch findings.
	// ListRepos fills them (computed, never persisted); other reads leave
	// them empty.
	OpenBySeverity map[Severity]int
	OpenKEV        int
	// ReviewScore is the risk score (0-100) of the repo's latest agent
	// review; nil when it was never reviewed. ListRepos fills it (computed).
	ReviewScore *float64
}

// JobTrigger says what started a job.
type JobTrigger string

const (
	TriggerManual   JobTrigger = "manual"
	TriggerSchedule JobTrigger = "schedule"
	TriggerPoll     JobTrigger = "poll" // only repos/branches whose commit moved
	TriggerAPI      JobTrigger = "api"
	TriggerMCP      JobTrigger = "mcp"
	TriggerCLI      JobTrigger = "cli"
)

// JobStatus is the lifecycle of a scan job.
type JobStatus string

const (
	JobQueued    JobStatus = "queued"
	JobRunning   JobStatus = "running"
	JobSucceeded JobStatus = "succeeded"
	JobFailed    JobStatus = "failed"
	JobCanceled  JobStatus = "canceled"
)

// Active reports whether the job is queued or running.
func (s JobStatus) Active() bool { return s == JobQueued || s == JobRunning }

// Job is one scan request. Scope: TargetID nil = every enabled target;
// Repo set = only that repo ("owner/name", or a URL for an ad-hoc repo).
type Job struct {
	ID          int64
	TargetID    *int64
	Repo        string
	Branch      string
	AuthProfile string // for ad-hoc repo jobs
	BaseURL     string // API base URL for an ad-hoc repo on GitHub Enterprise; "" = github.com
	Force       bool   // rescan even if HEAD and source data are unchanged
	Trigger     JobTrigger
	Status      JobStatus
	RunID       *int64
	Attempts    int
	RequestedBy string
	Error       string
	CreatedAt   time.Time
	StartedAt   *time.Time
	FinishedAt  *time.Time
}

// JobEvent is one progress line, streamed to the UI.
type JobEvent struct {
	ID      int64
	JobID   int64
	At      time.Time
	Level   string // info | warn | error
	Repo    string
	Message string
}

// Suppression silences a finding until ExpiresAt. A reason and an expiry are
// mandatory: nothing is suppressed forever or without explanation.
type Suppression struct {
	FindingID string
	Reason    string
	ExpiresAt time.Time
	Actor     string
	CreatedAt time.Time
}

// AuditEntry records a write action from the UI, API, MCP or CLI.
type AuditEntry struct {
	ID         int64
	At         time.Time
	Actor      string // trusted proxy header value, "cli", "mcp", or "anonymous"
	Action     string // e.g. "target.create", "finding.suppress", "job.cancel"
	ObjectType string
	ObjectID   string
	Details    map[string]any // never secret values
}

// MCPToken is a bearer token for the MCP HTTP transport. Only the SHA-256 of
// the token is stored; the token itself is shown once, at creation.
type MCPToken struct {
	ID         int64
	Name       string // unique; the audit actor is "mcp:<name>"
	Prefix     string // first characters of the token, to recognise it
	Hash       string // hex SHA-256 of the token
	CreatedBy  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	RevokedBy  string
}

// MCPTokenStatus is active, expired or revoked.
type MCPTokenStatus string

const (
	MCPTokenActive  MCPTokenStatus = "active"
	MCPTokenExpired MCPTokenStatus = "expired"
	MCPTokenRevoked MCPTokenStatus = "revoked"
)

// Status of the token at now (revoked wins over expired).
func (t MCPToken) Status(now time.Time) MCPTokenStatus {
	switch {
	case t.RevokedAt != nil:
		return MCPTokenRevoked
	case !now.Before(t.ExpiresAt):
		return MCPTokenExpired
	}
	return MCPTokenActive
}

# Heimdall

Heimdall watches every repository in your GitHub orgs, users or listed repos,
reads dependency manifests on the default (or configured) branch and any extra branches (`branches: ["release/*"]`), checks them
and the declared language runtimes against vulnerability and end-of-life data,
and tells you what to upgrade, through reports, Slack and an MCP server for AI agents.

Status: **MVP wired end to end** (Go, Node.js and Ruby — multi-language repos in one pass; OSV + endoflife + NVD/CISA KEV/EPSS enrichers with a 0–100 priority score, GitHub token/App/SSH,
Postgres, asynq + Valkey, Slack webhook, React UI). See [docs/PLAN.md](docs/PLAN.md) for what is next.
See [docs/PLAN.md](docs/PLAN.md).

## Build

Requires Go 1.26+.

```bash
make build      # bin/heimdall
make check      # go vet + go test -race
```

The PostgreSQL store contract runs only when a test database is given
(each test uses its own schema and drops it):

```bash
HEIMDALL_TEST_PG_DSN="postgres://localhost:5432/heimdall_test?sslmode=disable" make test-pg
```

## Use

```bash
cp configs/heimdall.example.yaml heimdall.yaml   # edit targets and auth profiles
export GITHUB_TOKEN=...                          # or a GitHub App / SSH profile
export HEIMDALL_PG_DSN="postgres://heimdall:***@localhost:5432/heimdall?sslmode=disable"
bin/heimdall db migrate
bin/heimdall config validate
bin/heimdall repos                               # check credentials and filters
bin/heimdall scan --fail-on HIGH                 # one scan in this process; exit 1 on findings
```

Web UI + API (jobs and the scheduler run in the same process; with `jobs.type: asynq`
you can scale out with `heimdall worker` and run `serve --api-only`):

```bash
make web build
export HEIMDALL_MASTER_KEY="$(openssl rand -base64 32)"   # to store secrets entered in the UI
bin/heimdall serve                                         # http://127.0.0.1:8080
```

Quick local try without Postgres/Valkey: set `store: { type: memory }` and `jobs: { type: inline }`.

Notifications: besides the `notify:` notifiers in the config file, add Slack Incoming
Webhooks in the web UI under **Settings → Notifiers** (needs `HEIMDALL_MASTER_KEY`): pick the
events each channel receives (none = all), enable/disable it and send a test message. The
webhook URL (`https://hooks.slack.com/...`) is stored encrypted and never shown again. These
channels get scan notifications from `serve`, `worker` and `scan` (when the master key is
set) and `notify_user` messages; other processes pick up changes within 30 s.

Login: to expose the web UI beyond loopback, set a username and password (at least 12
characters) and a fixed session secret, and serve it over HTTPS (`server.public_url:
https://...` marks the session cookie Secure):

```bash
export HEIMDALL_AUTH_USERNAME=admin
export HEIMDALL_AUTH_PASSWORD='...'                         # 12+ characters
export HEIMDALL_SESSION_SECRET="$(openssl rand -base64 32)" # sessions survive restarts, work across replicas
bin/heimdall serve --listen 0.0.0.0:8080
```

Without them there is no login (keep loopback, or put an SSO proxy in front and set
`server.trusted_user_header`). Sessions last 12 hours; changing the password ends them.

## MCP

`heimdall mcp` lets AI agents (Claude Code, Claude Desktop, any MCP client) read scan
results, research the libraries in use, feed findings back as an unverified `agent` source
and notify the team. Claude Code / Claude Desktop config (`.mcp.json` or
`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "heimdall": {
      "command": "/path/to/bin/heimdall",
      "args": ["mcp", "--transport", "stdio", "-c", "/path/to/heimdall.yaml"],
      "env": { "HEIMDALL_PG_DSN": "postgres://..." }
    }
  }
}
```

Or over HTTP: `bin/heimdall mcp --transport http` serves `http://127.0.0.1:8090/mcp`
(`--listen` / `mcp.listen`). Every request needs `Authorization: Bearer <token>`: create
tokens with an expiry (1–365 days) in the web UI under **Settings → MCP tokens**; the token
is shown once and only its SHA-256 is stored. Revoke keeps it listed (status revoked),
Delete removes it; either refuses the next request (a separate `heimdall mcp` process caches
lookups in memory for up to 15 s). Tool calls are audited as `mcp:<token name>`. The MCP
process must share the store with `heimdall serve` (Postgres).
Put a TLS proxy in front when it leaves loopback.

```bash
claude mcp add --transport http heimdall https://mcp.example.internal/mcp \
  --header "Authorization: Bearer hmcp_..."
```

- **Read tools**: `list_targets`, `list_repos`, `get_inventory`, `get_analysis_queue`,
  `get_analyses`, `get_findings`, `get_finding`, `get_upgrade_plan`, `get_runtime_status`,
  `list_runs`, `diff_scans`, `list_sources`, `get_scan_status`, `triage_queue`,
  `get_assessments`.
- **Gated tools**, off by default, enabled by a flag or the config (flags only enable):
  `scan_target` / `scan_repo` (`--allow-scan`, `mcp.allow_scan`; they queue jobs that
  `heimdall serve` or `heimdall worker` executes, `mcp` runs no workers),
  `submit_advisory` / `submit_analysis` / `submit_assessment` (`--allow-agent-writes`,
  `mcp.allow_agent_writes`),
  `notify_user` (`--allow-notify`, `mcp.allow_notify`; deduplicated, at most
  `mcp.notify_daily_limit` messages per UTC day, default 20). Disabled tools stay listed and
  answer with the flag that enables them.
- Agent advisories use ids `HEIMDALL-AGENT-<year>-<n>` (public ids go in `aliases`), need
  https evidence and a confidence, and are always stored unverified; they merge with the
  public record once OSV publishes one sharing an alias.
- Finding triage: `triage_queue` lists open HIGH+ (and any KEV or malicious) dependency
  findings without a fresh agent assessment, one item per advisory and package version
  across repos. `submit_assessment` records a decision (`fix-now`, `schedule`, `monitor`,
  `not-affected`, `false-positive`), a 0–100 score, a rationale and evidence, for every repo
  or (`repo_specific`) one repo. An assessment stays fresh for 30 days unless the finding's
  severity, CVSS, KEV, malicious flag, EPSS (to 0.1) or fix versions change.
  `get_finding` / `get_findings` show the latest one as `agent_assessment`; it never changes
  a finding's priority or status.
- Repo reviews: `repo_review_queue` lists repos to review, most at risk first — never
  reviewed, or reviewed but with new/resolved findings, changed direct dependencies or new
  code (the head moved) since. `get_repo_review_context` returns the SSH `clone_url`, the
  previous reviews and only the delta since the latest (`code_changed`, `since_sha..head_sha`);
  the agent checks the code out with its own read-only access (git over SSH or `gh`), reads
  all of it the first time and only the diff afterwards. `submit_repo_review` records a
  verdict (`ok`, `watch`, `action-required`), a 0–100 risk score, a summary, the code read
  (`code_scope`: `full`, `diff`, `none`) and the security issues found in it (`code_issues`:
  file:line, CWE, severity, fix, and `new`/`open`/`resolved` against the previous review),
  shown on the repo page as unverified. Agents never write to GitHub themselves.
- Publishing reviews to GitHub: with `issues.auth` set to a token auth profile (config or
  web UI; a fine-grained token with **Issues: read and write** on the repos), the repo page
  and the gated MCP tool `publish_repo_review` (`mcp.allow_issues`, config only) post the
  latest review to one GitHub issue per repo, labelled `issues.labels` (default
  `heimdall-security`): the first publish opens it, later reviews are added as comments, and
  a closed issue is replaced by a new one. Each review is posted once; the body is marked as
  an unverified AI review and links back to Heimdall when `server.public_url` is set.
- Every tool call is written to the audit log as `mcp:<client name>`. No tool returns secrets.
- Resources: `heimdall://runs/latest`, `heimdall://config` (redacted). Prompts: the routines
  in [prompts/](prompts) (`daily-scan`, `analyze-library`, `refresh-intel`,
  `triage-findings`, `review-repo`).
- The inventory, analysis queue, agent writes and `notify_user` use the store's agent
  intelligence (`store.Intel`), implemented by both `postgres` and `memory`. The inventory
  is filled by scans, so run a scan before asking agents to analyze libraries.

## Docs

- [docs/PLAN.md](docs/PLAN.md): MVP scope and delivery plan
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): layers, dependency rule, plugin mechanics
- [docs/WEBAPP.md](docs/WEBAPP.md): web app design (UI, REST API, job queue, encrypted secrets)
- [docs/ACCESS.md](docs/ACCESS.md): login, MCP tokens, GitHub tokens, Slack channels managed in the UI
- [docs/AGENT-REVIEW.md](docs/AGENT-REVIEW.md): security reviews of repos by AI agents (code + findings), GitHub issues
- [docs/PLUGINS.md](docs/PLUGINS.md): how to add a VCS, auth method, ecosystem, source, notifier, report or store

-- Repo list sorted by risk (GET /repos?sort=risk) and its open counts:
-- ListRepos counts each repo's open primary-branch findings with an
-- index-only scan of this partial index instead of reading findings rows.
CREATE INDEX findings_open_primary_idx ON findings (repo) INCLUDE (severity_rank, in_kev)
    WHERE status = 'open' AND branch = '';

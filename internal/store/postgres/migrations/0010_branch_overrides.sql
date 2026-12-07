-- Primary branch overrides.
-- targets.branch_overrides: from config, by repo name glob
--   ([{"repos": ["dax-*"], "branch": "uat/1.1.12"}]).
-- repos.scan_branch: set per repo from the web app; wins over the target.
-- repos.last_ref: the primary branch last scanned (last_head_sha's branch).
ALTER TABLE targets ADD COLUMN branch_overrides jsonb NOT NULL DEFAULT '[]';
ALTER TABLE repos
    ADD COLUMN scan_branch text NOT NULL DEFAULT '',
    ADD COLUMN last_ref    text NOT NULL DEFAULT '';

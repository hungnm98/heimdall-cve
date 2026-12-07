-- Append-only history of agent repo reviews (one repo, primary branch, one
-- commit). findings/deps keep what the agent saw so the next review only
-- covers what changed since (open finding ids; direct "eco/name@version").
CREATE TABLE repo_reviews (
    id          bigserial   PRIMARY KEY,
    repo        text        COLLATE "C" NOT NULL,
    branch      text        NOT NULL,
    head_sha    text        NOT NULL,
    base_sha    text        NOT NULL,
    verdict     text        NOT NULL,
    score       double precision NOT NULL,
    summary     text        NOT NULL,
    evidence    text[]      NOT NULL DEFAULT '{}',
    confidence  text        NOT NULL,
    findings    text[]      NOT NULL DEFAULT '{}',
    deps        text[]      NOT NULL DEFAULT '{}',
    reviewed_by text        NOT NULL,
    reviewed_at timestamptz NOT NULL
);
-- RepoReviews (newest first per repo) and LatestRepoReviews (DISTINCT ON repo).
CREATE INDEX repo_reviews_repo_idx ON repo_reviews (repo, id DESC);

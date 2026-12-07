-- The GitHub issue Heimdall keeps per repo for published agent reviews:
-- opened by the first published review, then one comment per review.
CREATE TABLE repo_issues (
    repo           text        COLLATE "C" PRIMARY KEY,
    number         integer     NOT NULL,
    url            text        NOT NULL,
    last_review_id bigint      NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

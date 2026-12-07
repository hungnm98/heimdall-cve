-- Code an agent read for a review and the security issues it found there.
ALTER TABLE repo_reviews
    ADD COLUMN code_scope  text  NOT NULL DEFAULT 'none',
    ADD COLUMN code_issues jsonb NOT NULL DEFAULT '[]';

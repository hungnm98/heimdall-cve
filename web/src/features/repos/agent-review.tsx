import { useQuery } from "@tanstack/react-query";
import { Bot, ChevronRight, Github } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { ApiError, errorMessage } from "@/api/problem";
import { repoReviewQuery, usePublishRepoReview } from "@/api/queries";
import type { CodeIssue, RepoIssue, RepoReview } from "@/api/types";
import { RepoVerdictBadge, SeverityBadge } from "@/components/badges";
import { ExtLink, RelativeTime } from "@/components/common";
import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/misc";
import { cn } from "@/lib/utils";

/** "pkg.go.dev/vuln/GO-2026-6612": host + path, trimmed to `max` characters. */
function evidenceLabel(url: string, max = 40): string {
  let label = url;
  try {
    const u = new URL(url);
    label = (u.host + u.pathname).replace(/\/$/, "");
  } catch {
    // Not a URL: show it as given.
  }
  return label.length > max ? `${label.slice(0, max - 1)}…` : label;
}

const STATUS_LABEL: Record<CodeIssue["status"], string> = { new: "New", open: "Still open", resolved: "Resolved" };

function CodeIssueItem({ issue: i, htmlUrl, sha }: { issue: CodeIssue; htmlUrl?: string; sha: string }) {
  const resolved = i.status === "resolved";
  const loc = i.line > 0 ? `${i.file}:${i.line}` : i.file;
  const href = htmlUrl ? `${htmlUrl}/blob/${sha}/${i.file}${i.line > 0 ? `#L${i.line}` : ""}` : undefined;
  const cweNum = /^CWE-(\d+)$/i.exec(i.cwe.trim())?.[1];
  return (
    <li className={cn("text-sm", resolved && "opacity-60")}>
      <details className="group">
        <summary className="flex cursor-pointer list-none items-start gap-2 [&::-webkit-details-marker]:hidden">
          <ChevronRight aria-hidden className="mt-1 size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" />
          <span className="flex min-w-0 flex-1 items-start gap-2">
            <span className="shrink-0">
              <SeverityBadge severity={i.severity} />
            </span>
            <span className={cn("min-w-0 flex-1 font-medium", resolved && "line-through")}>{i.title}</span>
            <span
              className={cn(
                "shrink-0 rounded-full border px-2 py-0.5 text-xs",
                i.status === "new" ? "border-primary/40 text-primary" : "text-muted-foreground",
              )}
            >
              {STATUS_LABEL[i.status]}
            </span>
          </span>
        </summary>
        <div className="mt-1 flex flex-col gap-2 pl-5">
          <div className="flex flex-wrap gap-x-3 text-xs">
            {href ? (
              <ExtLink href={href}>
                <code>{loc}</code>
              </ExtLink>
            ) : (
              <code>{loc}</code>
            )}
            {cweNum ? (
              <ExtLink href={`https://cwe.mitre.org/data/definitions/${cweNum}.html`}>{i.cwe.trim().toUpperCase()}</ExtLink>
            ) : i.cwe ? (
              <span>{i.cwe}</span>
            ) : null}
          </div>
          {i.detail ? <Markdown>{i.detail}</Markdown> : null}
          {i.fix ? (
            <div>
              <p className="text-xs font-semibold text-muted-foreground">Fix</p>
              <Markdown>{i.fix}</Markdown>
            </div>
          ) : null}
        </div>
      </details>
    </li>
  );
}

function CodeReview({ review: r, htmlUrl }: { review: RepoReview; htmlUrl?: string }) {
  const scope =
    r.code_scope === "full" ? (
      <>
        Code: full repo at <code className="text-xs">{r.head_sha.slice(0, 10)}</code>
      </>
    ) : r.code_scope === "diff" ? (
      <>
        Code: diff since{" "}
        {r.base_sha ? <code className="text-xs">{r.base_sha.slice(0, 10)}</code> : "the previous review"}
      </>
    ) : (
      "Code not reviewed (findings and dependencies only)"
    );
  const issues = r.code_issues ?? [];
  return (
    <div className="mt-3">
      <p className="text-xs text-muted-foreground">{scope}</p>
      {r.code_scope !== "none" ? (
        issues.length ? (
          <ul aria-label="Code issues" className="mt-1 flex flex-col gap-1.5">
            {issues.map((i, n) => (
              <CodeIssueItem key={`${i.file}:${i.line}:${n}`} issue={i} htmlUrl={htmlUrl} sha={r.head_sha} />
            ))}
          </ul>
        ) : (
          <p className="mt-1 text-sm">No code issues found</p>
        )
      ) : null}
    </div>
  );
}

function ReviewBody({ review: r, htmlUrl }: { review: RepoReview; htmlUrl?: string }) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
        <RepoVerdictBadge verdict={r.verdict} />
        <span className="tabular-nums">
          Risk <span className="font-semibold">{Math.round(r.score)}</span>/100
        </span>
        <span className="text-muted-foreground">{r.confidence} confidence</span>
        <span className="text-muted-foreground">
          <code className="text-xs">{r.head_sha.slice(0, 10)}</code> · <RelativeTime value={r.reviewed_at} /> · {r.reviewed_by}
        </span>
      </div>
      {/* Agent input: Markdown without raw HTML (see Markdown). */}
      <Markdown className="mt-2">{r.summary}</Markdown>
      {r.evidence.length ? (
        <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs">
          {r.evidence.map((e) => (
            <li key={e} title={e}>
              <ExtLink href={e}>{evidenceLabel(e)}</ExtLink>
            </li>
          ))}
        </ul>
      ) : null}
      <CodeReview review={r} htmlUrl={htmlUrl} />
    </>
  );
}

/** Publishes the latest review to the repo's GitHub issue, or links to it once it is there. */
function GitHubIssueAction({ owner, name, issue }: { owner: string; name: string; issue?: RepoIssue }) {
  const publish = usePublishRepoReview();
  const [open, setOpen] = React.useState(false);
  if (issue?.published_latest) {
    return <ExtLink href={issue.url} className="text-xs">GitHub issue #{issue.number}</ExtLink>;
  }
  const label = issue ? `Post to GitHub issue #${issue.number}` : "Create GitHub issue";
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <Github aria-hidden /> {label}
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title="Post this review to GitHub?"
        description="Everyone with access to the repository will see it."
        confirmLabel={label}
        pending={publish.isPending}
        onConfirm={() =>
          publish.mutate(
            { owner, name },
            {
              onSuccess: (res) => {
                setOpen(false);
                toast.success(res.created ? `Opened GitHub issue #${res.number}` : `Posted to GitHub issue #${res.number}`, {
                  description: (
                    <a href={res.url} target="_blank" rel="noreferrer noopener" className="underline">
                      Open issue #{res.number}
                    </a>
                  ),
                });
              },
              onError: (err) => {
                setOpen(false);
                toast.error(errorMessage(err));
              },
            },
          )
        }
      />
    </>
  );
}

/**
 * The AI agent's security review of the repo (unverified): the latest one,
 * whether findings, direct dependencies or the code changed since, and earlier
 * ones. Renders nothing when the store has no agent intelligence (404).
 */
export function AgentReviewPanel({ owner, name, htmlUrl }: { owner: string; name: string; htmlUrl?: string }) {
  const q = useQuery(repoReviewQuery(owner, name));
  if (q.isPending) return <Skeleton className="mb-5 h-20 w-full" />;
  if (q.isError) {
    if (q.error instanceof ApiError && q.error.status === 404) return null;
    return <p className="mb-5 text-sm text-muted-foreground">AI review unavailable.</p>;
  }
  const { status, latest, history, delta, issues_enabled, issue } = q.data;
  return (
    <section aria-labelledby="agent-review-title" className="mb-5 rounded-lg border p-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 id="agent-review-title" className="flex items-center gap-2 text-sm font-semibold">
          <Bot aria-hidden className="size-4" /> AI security review
          <span className="font-normal text-muted-foreground">— unverified</span>
        </h2>
        {latest && issues_enabled ? <GitHubIssueAction owner={owner} name={name} issue={issue} /> : null}
      </div>
      {!latest ? (
        <p className="text-sm text-muted-foreground">Not reviewed yet. Agents pick it up from the review queue after a scan.</p>
      ) : (
        <>
          <ReviewBody review={latest} htmlUrl={htmlUrl} />
          {status === "outdated" && delta ? (
            <p role="status" className="mt-3 rounded-md bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-200">
              Changed since this review: {delta.code_changed ? "code changed, " : ""}
              {delta.new_findings.length} new finding(s), {delta.resolved_findings.length} resolved,{" "}
              {delta.added_deps.length + delta.removed_deps.length} direct dependency change(s). The next review covers only this change.
              {delta.compare_url ? (
                <>
                  {" "}
                  <ExtLink href={delta.compare_url}>Code diff</ExtLink>
                </>
              ) : null}
            </p>
          ) : null}
          {history.length ? (
            <details className="mt-3 text-sm">
              <summary className="cursor-pointer text-muted-foreground">Earlier reviews ({history.length})</summary>
              <ol className="mt-2 flex flex-col gap-3 border-l pl-3">
                {history.map((r) => (
                  <li key={r.id}>
                    <ReviewBody review={r} htmlUrl={htmlUrl} />
                  </li>
                ))}
              </ol>
            </details>
          ) : null}
          {!issues_enabled ? (
            <p className="mt-3 text-xs text-muted-foreground">Set issues.auth to publish reviews to GitHub.</p>
          ) : null}
        </>
      )}
    </section>
  );
}

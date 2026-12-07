import { useQuery } from "@tanstack/react-query";
import { Bot } from "lucide-react";
import { ApiError } from "@/api/problem";
import { repoReviewQuery } from "@/api/queries";
import type { RepoReview } from "@/api/types";
import { RepoVerdictBadge } from "@/components/badges";
import { ExtLink, RelativeTime } from "@/components/common";
import { Skeleton } from "@/components/ui/misc";

function ReviewBody({ review: r }: { review: RepoReview }) {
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
      {/* Plain text on purpose: the summary is agent input, never rendered as HTML. */}
      <p className="mt-2 whitespace-pre-wrap break-words text-sm">{r.summary}</p>
      {r.evidence.length ? (
        <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs">
          {r.evidence.map((e) => (
            <li key={e}>
              <ExtLink href={e}>{new URL(e).host}</ExtLink>
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}

/**
 * The AI agent's security review of the repo (unverified): the latest one,
 * whether findings or direct dependencies changed since, and earlier ones.
 * Renders nothing when the store has no agent intelligence (404).
 */
export function AgentReviewPanel({ owner, name }: { owner: string; name: string }) {
  const q = useQuery(repoReviewQuery(owner, name));
  if (q.isPending) return <Skeleton className="mb-5 h-20 w-full" />;
  if (q.isError) {
    if (q.error instanceof ApiError && q.error.status === 404) return null;
    return <p className="mb-5 text-sm text-muted-foreground">AI review unavailable.</p>;
  }
  const { status, latest, history, delta } = q.data;
  return (
    <section aria-labelledby="agent-review-title" className="mb-5 rounded-lg border p-4">
      <h2 id="agent-review-title" className="mb-2 flex items-center gap-2 text-sm font-semibold">
        <Bot aria-hidden className="size-4" /> AI security review
        <span className="font-normal text-muted-foreground">— unverified</span>
      </h2>
      {!latest ? (
        <p className="text-sm text-muted-foreground">Not reviewed yet. Agents pick it up from the review queue after a scan.</p>
      ) : (
        <>
          <ReviewBody review={latest} />
          {status === "outdated" && delta ? (
            <p role="status" className="mt-3 rounded-md bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-200">
              Changed since this review: {delta.new_findings.length} new finding(s), {delta.resolved_findings.length} resolved,{" "}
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
                    <ReviewBody review={r} />
                  </li>
                ))}
              </ol>
            </details>
          ) : null}
        </>
      )}
    </section>
  );
}

import { useInfiniteQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight } from "lucide-react";
import * as React from "react";
import { findingsQuery } from "@/api/queries";
import type { FindingGroup, FindingGroupSort, FindingsQuery } from "@/api/types";
import { KevBadge, MaliciousBadge, SeverityBadge } from "@/components/badges";
import { ErrorState, LoadMore, RelativeTime } from "@/components/common";
import { Skeleton } from "@/components/ui/misc";
import { SortableTH, type SortOrder, type SortState } from "@/components/ui/sortable-header";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { FindingsTable } from "./findings-table";

export type GroupSortState = SortState<FindingGroupSort>;

/** Order of a column's first click: worst / most repos first, ids A→Z. */
export const GROUP_SORT_FIRST: Record<FindingGroupSort, SortOrder> = {
  severity: "desc",
  priority: "desc",
  repos: "desc",
  advisory: "asc",
};

/** The API's default order (GET /finding-groups without sort). */
export const DEFAULT_GROUP_SORT: GroupSortState = { key: "severity", order: "desc" };

/** The CVE alias shown next to a non-CVE advisory id (GHSA-, GO-...), if any. */
export function cveOf(g: Pick<FindingGroup, "advisory_id" | "aliases">) {
  if (g.advisory_id.startsWith("CVE-")) return undefined;
  return g.aliases.find((a) => a.startsWith("CVE-"));
}

const COLS = 8;

/** The findings of one advisory (same filters), loaded when its row is expanded. */
function GroupFindings({ filters, advisoryId }: { filters: FindingsQuery; advisoryId: string }) {
  const q = useInfiniteQuery(findingsQuery({ ...filters, q: advisoryId, sort: "repo", order: "asc" }));
  if (q.isPending) return <Skeleton className="h-16 w-full" />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  // q matches package names by substring too: keep only this advisory's findings.
  const findings = q.data.pages.flatMap((p) => p.items).filter((f) => f.advisory_id === advisoryId);
  return (
    <>
      <FindingsTable findings={findings} caption={`Findings of ${advisoryId}`} />
      {q.hasNextPage || findings.length > 20 ? (
        <LoadMore
          shown={findings.length}
          hasNextPage={q.hasNextPage}
          isFetchingNextPage={q.isFetchingNextPage}
          fetchNextPage={q.fetchNextPage}
        />
      ) : null}
    </>
  );
}

function GroupRow({ group: g, filters }: { group: FindingGroup; filters: FindingsQuery }) {
  const [open, setOpen] = React.useState(false);
  const cve = cveOf(g);
  const panelId = `group-${g.advisory_id}`;
  return (
    <>
      <TR className="cursor-pointer" onClick={() => setOpen((o) => !o)}>
        <TD className="w-8 pr-0">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={panelId}
            aria-label={`${open ? "Hide" : "Show"} findings of ${g.advisory_id}`}
            onClick={(e) => {
              e.stopPropagation();
              setOpen((o) => !o);
            }}
            className="rounded p-0.5 text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {open ? <ChevronDown aria-hidden className="size-4" /> : <ChevronRight aria-hidden className="size-4" />}
          </button>
        </TD>
        <TD>
          <SeverityBadge severity={g.severity} />
        </TD>
        <TD className="tabular-nums">
          {g.priority ? <span className="font-semibold">{Math.round(g.priority)}</span> : <span className="text-muted-foreground">—</span>}
        </TD>
        <TD>
          <div className="min-w-56 max-w-md">
            <div className="flex flex-wrap items-center gap-1">
              <span className="font-mono font-medium">{g.advisory_id}</span>
              {cve ? <span className="font-mono text-xs text-muted-foreground">{cve}</span> : null}
              {g.in_kev ? <KevBadge /> : null}
              {g.malicious ? <MaliciousBadge /> : null}
            </div>
            {g.summary ? <p className="mt-0.5 line-clamp-1 text-xs text-muted-foreground">{g.summary}</p> : null}
          </div>
        </TD>
        <TD>
          <div className="max-w-64 truncate" title={g.packages.join(", ")}>
            {g.packages.slice(0, 3).join(", ")}
            {g.packages.length > 3 ? <span className="text-muted-foreground"> +{g.packages.length - 3}</span> : null}
          </div>
        </TD>
        <TD className="tabular-nums font-semibold">{g.repos.toLocaleString()}</TD>
        <TD className="tabular-nums text-muted-foreground">{g.findings.toLocaleString()}</TD>
        <TD>
          <RelativeTime value={g.first_seen} />
        </TD>
      </TR>
      {open ? (
        <tr id={panelId} className="bg-muted/30">
          <td colSpan={COLS} className="px-4 py-3">
            <GroupFindings filters={filters} advisoryId={g.advisory_id} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

/**
 * One row per advisory (CVE / GHSA / GO / EOL id) across repos, sorted on the
 * server. Expanding a row loads that advisory's findings with the same filters.
 */
export function FindingGroupsTable({
  groups,
  filters,
  sort,
  onSortChange,
}: {
  groups: FindingGroup[];
  /** The page's filters, applied to each group's findings too. */
  filters: FindingsQuery;
  sort: GroupSortState;
  onSortChange: (s: GroupSortState) => void;
}) {
  const th = (key: FindingGroupSort, label: string) => (
    <SortableTH sortKey={key} first={GROUP_SORT_FIRST[key]} sort={sort} onSort={onSortChange}>
      {label}
    </SortableTH>
  );
  return (
    <Table aria-rowcount={groups.length + 1}>
      <caption className="sr-only">Findings by advisory</caption>
      <THead>
        <tr>
          <TH className="w-8">
            <span className="sr-only">Expand</span>
          </TH>
          {th("severity", "Severity")}
          {th("priority", "Priority")}
          {th("advisory", "Advisory")}
          <TH>Packages</TH>
          {th("repos", "Repos")}
          <TH>Findings</TH>
          <TH>First seen</TH>
        </tr>
      </THead>
      <TBody>
        {groups.map((g) => (
          <GroupRow key={g.advisory_id} group={g} filters={filters} />
        ))}
      </TBody>
    </Table>
  );
}

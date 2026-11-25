import { useInfiniteQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { SearchX } from "lucide-react";
import { findingGroupsQuery, findingsQuery } from "@/api/queries";
import { EmptyState, ErrorState, LoadMore, PageHeader, TableSkeleton } from "@/components/common";
import { Button } from "@/components/ui/button";
import { clearFilters, type FindingSearch, FindingsFilters, hasFilters, toFindingsQuery, toGroupsQuery } from "./filters";
import { DEFAULT_GROUP_SORT, FindingGroupsTable, GROUP_SORT_FIRST, type GroupSortState } from "./finding-groups-table";
import { DEFAULT_FINDING_SORT, FINDING_SORT_FIRST, FindingsTable, type FindingSortState } from "./findings-table";

const route = getRouteApi("/findings");

/** The sort shown by the table for the URL's sort/order (absent: the API default). */
export function sortOfSearch(s: FindingSearch): FindingSortState {
  const key = s.sort ?? DEFAULT_FINDING_SORT.key;
  return { key, order: s.order ?? FINDING_SORT_FIRST[key] };
}

/** URL sort/order for a table sort; the API default leaves the URL clean. */
export function searchOfSort(s: FindingSortState): Pick<FindingSearch, "sort" | "order"> {
  const isDefault = s.key === DEFAULT_FINDING_SORT.key && s.order === DEFAULT_FINDING_SORT.order;
  return isDefault ? { sort: undefined, order: undefined } : { sort: s.key, order: s.order };
}

/** The advisory view's sort for the URL's gsort/gorder (absent: the API default). */
export function groupSortOfSearch(s: FindingSearch): GroupSortState {
  const key = s.gsort ?? DEFAULT_GROUP_SORT.key;
  return { key, order: s.gorder ?? GROUP_SORT_FIRST[key] };
}

function ViewToggle({ view }: { view: FindingSearch["view"] }) {
  const navigate = route.useNavigate();
  const set = (v: FindingSearch["view"]) => void navigate({ search: (prev) => ({ ...prev, view: v }), replace: true });
  return (
    <div role="group" aria-label="Group findings" className="inline-flex rounded-md border p-0.5">
      {(
        [
          [undefined, "By finding"],
          ["advisory", "By advisory"],
        ] as const
      ).map(([v, label]) => (
        <Button key={label} size="sm" variant={view === v ? "secondary" : "ghost"} aria-pressed={view === v} onClick={() => set(v)}>
          {label}
        </Button>
      ))}
    </div>
  );
}

function AdvisoryGroups({ search }: { search: FindingSearch }) {
  const navigate = route.useNavigate();
  const q = useInfiniteQuery(findingGroupsQuery(toGroupsQuery(search)));
  const groups = q.data?.pages.flatMap((p) => p.items) ?? [];
  if (q.isPending) return <TableSkeleton rows={8} cols={7} />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (groups.length === 0) return <NoFindings search={search} />;
  return (
    <>
      <FindingGroupsTable
        groups={groups}
        filters={toFindingsQuery({ ...search, sort: undefined, order: undefined })}
        sort={groupSortOfSearch(search)}
        onSortChange={(s) => {
          const isDefault = s.key === DEFAULT_GROUP_SORT.key && s.order === DEFAULT_GROUP_SORT.order;
          void navigate({
            search: (prev) => ({ ...prev, gsort: isDefault ? undefined : s.key, gorder: isDefault ? undefined : s.order }),
            replace: true,
          });
        }}
      />
      <LoadMore shown={groups.length} hasNextPage={q.hasNextPage} isFetchingNextPage={q.isFetchingNextPage} fetchNextPage={q.fetchNextPage} />
    </>
  );
}

function NoFindings({ search }: { search: FindingSearch }) {
  const navigate = route.useNavigate();
  return hasFilters(search) ? (
    <EmptyState
      icon={SearchX}
      title="No findings match these filters"
      description="Try a lower minimum severity, another status, or clear the filters."
      action={
        <Button variant="outline" onClick={() => void navigate({ search: clearFilters, replace: true })}>
          Clear filters
        </Button>
      }
    />
  ) : (
    <EmptyState
      title="No findings yet"
      description="Run a scan to check your repositories for vulnerable dependencies and EOL runtimes."
      action={
        <Button asChild>
          <Link to="/targets">Set up targets</Link>
        </Button>
      }
    />
  );
}

export function FindingsPage() {
  const search = route.useSearch();
  const byAdvisory = search.view === "advisory";
  return (
    <>
      <PageHeader
        title="Findings"
        description={
          byAdvisory
            ? "One row per advisory (CVE) across all repositories. Expand a row for the affected repos."
            : "Vulnerable dependencies, malicious packages and end-of-life runtimes, worst first. Sort by any column with an arrow."
        }
        actions={<ViewToggle view={search.view} />}
      />
      <FindingsFilters />
      {byAdvisory ? <AdvisoryGroups search={search} /> : <FindingList search={search} />}
    </>
  );
}

function FindingList({ search }: { search: FindingSearch }) {
  const navigate = route.useNavigate();
  const q = useInfiniteQuery(findingsQuery(toFindingsQuery(search)));
  const findings = q.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <>
      {q.isPending ? (
        <TableSkeleton rows={8} cols={6} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : findings.length === 0 ? (
        <NoFindings search={search} />
      ) : (
        <>
          <FindingsTable
            findings={findings}
            virtualize
            caption="Findings"
            sort={sortOfSearch(search)}
            onSortChange={(s) => void navigate({ search: (prev) => ({ ...prev, ...searchOfSort(s) }), replace: true })}
          />
          <LoadMore
            shown={findings.length}
            hasNextPage={q.hasNextPage}
            isFetchingNextPage={q.isFetchingNextPage}
            fetchNextPage={q.fetchNextPage}
          />
        </>
      )}
    </>
  );
}

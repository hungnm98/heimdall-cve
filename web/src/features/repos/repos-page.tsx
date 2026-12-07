import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { Lock, Play, Search } from "lucide-react";
import * as React from "react";
import { reposQuery, targetsQuery } from "@/api/queries";
import type { RepoSort } from "@/api/types";
import { SeverityCounts } from "@/components/badges";
import { EmptyState, ErrorState, LoadMore, PageHeader, RelativeTime, TableSkeleton } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { SortableTH, type SortState } from "@/components/ui/sortable-header";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { useScan } from "@/features/jobs/use-scan";

const route = getRouteApi("/repos");

const DEFAULT_REPO_SORT: SortState<RepoSort> = { key: "name", order: "asc" };

export function ReposPage() {
  const { q: search, sort, order } = route.useSearch();
  const navigate = route.useNavigate();
  const [text, setText] = React.useState(search ?? "");
  React.useEffect(() => setText(search ?? ""), [search]);
  React.useEffect(() => {
    const t = setTimeout(() => {
      if ((text.trim() || undefined) !== search) void navigate({ search: (p) => ({ ...p, q: text.trim() || undefined }), replace: true });
    }, 300);
    return () => clearTimeout(t);
  }, [text, search, navigate]);

  // Sorted on the server: the list is paginated (open counts are per page, so not sortable).
  const q = useInfiniteQuery(reposQuery({ q: search, sort, order }));
  const repoSort: SortState<RepoSort> = { key: sort ?? "name", order: order ?? (sort === "last_scanned" ? "desc" : "asc") };
  const onSort = (s: SortState<RepoSort>) => {
    const isDefault = s.key === DEFAULT_REPO_SORT.key && s.order === DEFAULT_REPO_SORT.order;
    void navigate({ search: (p) => ({ ...p, sort: isDefault ? undefined : s.key, order: isDefault ? undefined : s.order }), replace: true });
  };
  const targets = useQuery(targetsQuery());
  const labelOf = (id: number) => targets.data?.items.find((t) => t.id === id)?.label ?? `#${id}`;
  const repos = q.data?.pages.flatMap((p) => p.items) ?? [];
  const scan = useScan();

  return (
    <>
      <PageHeader title="Repositories" description="Repositories discovered from your targets, with their open findings." />
      <div className="relative mb-4 max-w-md">
        <label htmlFor="repo-q" className="sr-only">
          Search repositories
        </label>
        <Search aria-hidden className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
        <Input id="repo-q" type="search" className="pl-8" placeholder="Search owner/name" value={text} onChange={(e) => setText(e.target.value)} />
      </div>
      {q.isPending ? (
        <TableSkeleton />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : repos.length === 0 ? (
        search ? (
          <EmptyState title={`No repositories match “${search}”`} action={<Button variant="outline" onClick={() => setText("")}>Clear search</Button>} />
        ) : (
          <EmptyState
            title="No repositories yet"
            description="Repositories appear here after a target is scanned."
            action={
              <Button asChild>
                <Link to="/targets/new">Add a target</Link>
              </Button>
            }
          />
        )
      ) : (
        <>
          <Table>
            <caption className="sr-only">Repositories</caption>
            <THead>
              <tr>
                <SortableTH sortKey="name" first="asc" sort={repoSort} onSort={onSort}>
                  Repository
                </SortableTH>
                <TH>Open findings</TH>
                <TH className="hidden md:table-cell">Target</TH>
                <TH className="hidden sm:table-cell">Branch</TH>
                <SortableTH sortKey="last_scanned" first="desc" sort={repoSort} onSort={onSort}>
                  Last scan
                </SortableTH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {repos.map((r) => (
                <TR key={`${r.target_id}:${r.full_name}`}>
                  <TD>
                    <Link to="/repos/$owner/$name" params={{ owner: r.owner, name: r.name }} className="font-medium hover:underline">
                      {r.full_name}
                    </Link>
                    {r.private ? <Lock aria-label="private" className="ml-1 inline size-3 text-muted-foreground" /> : null}
                    {r.archived ? <span className="ml-1 text-xs text-muted-foreground">(archived)</span> : null}
                  </TD>
                  <TD>
                    <SeverityCounts counts={r.open_by_severity} />
                  </TD>
                  <TD className="hidden whitespace-nowrap text-muted-foreground md:table-cell">{labelOf(r.target_id)}</TD>
                  <TD className="hidden sm:table-cell">
                    <code className="text-xs">{r.last_ref || r.ref || r.default_branch}</code>
                    {r.scan_branch ? (
                      <span className="ml-1 text-xs text-sky-700 dark:text-sky-300" title={`Primary branch chosen for this repo: ${r.scan_branch}`}>
                        {r.scan_branch === r.last_ref ? "custom" : `→ ${r.scan_branch}`}
                      </span>
                    ) : null}
                  </TD>
                  <TD>
                    <RelativeTime value={r.last_scanned_at} fallback="never" />
                  </TD>
                  <TD className="text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      aria-label={`Scan ${r.full_name}`}
                      onClick={() => scan.mutate({ target_id: r.target_id, repo: r.full_name }, `Scan of ${r.full_name}`)}
                    >
                      <Play aria-hidden /> Scan
                    </Button>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
          <LoadMore shown={repos.length} hasNextPage={q.hasNextPage} isFetchingNextPage={q.isFetchingNextPage} fetchNextPage={q.fetchNextPage} />
        </>
      )}
    </>
  );
}

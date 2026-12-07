import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { ChevronLeft, GitBranch, Pencil, Play, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { errorMessage } from "@/api/problem";
import { repoQuery, targetsQuery, useSetScanBranch } from "@/api/queries";
import type { RepoDetail } from "@/api/types";
import { BumpBadge, SeverityBadge, SeverityCounts, SupportBadge } from "@/components/badges";
import { CopyButton, EmptyState, ErrorState, ExtLink, Field, RelativeTime } from "@/components/common";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { Checkbox, NativeSelect } from "@/components/ui/input";
import { Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/misc";
import { SortableTH, useClientSort } from "@/components/ui/sortable-header";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { FindingsTable } from "@/features/findings/findings-table";
import { useScan } from "@/features/jobs/use-scan";
import { AgentReviewPanel } from "@/features/repos/agent-review";
import { BranchPicker } from "@/features/repos/branch-picker";
import { SEVERITY_RANK } from "@/lib/severity";
import { repoUrl } from "@/lib/utils";

const route = getRouteApi("/repos/$owner/$name");

type PlanItem = RepoDetail["upgrade_plan"][number];
const PLAN_SORT = {
  severity: (u: PlanItem) => SEVERITY_RANK[u.severity],
  package: (u: PlanItem) => u.package.name,
};

type RuntimeItem = RepoDetail["runtimes"][number];
const RUNTIME_SORT = {
  runtime: (r: RuntimeItem) => `${r.name} ${r.version}`,
  support: (r: RuntimeItem) => r.status,
  eol: (r: RuntimeItem) => r.eol_date,
};

function UpgradePlan({ plan }: { plan: RepoDetail["upgrade_plan"] }) {
  const { sorted, sort, setSort } = useClientSort(plan, PLAN_SORT);
  if (plan.length === 0)
    return <EmptyState title="Nothing to upgrade" description="No open dependency finding has a recommended version." />;
  return (
    <Table>
      <caption className="sr-only">Upgrade plan</caption>
      <THead>
        <tr>
          <SortableTH sortKey="severity" first="desc" sort={sort} onSort={setSort}>
            Severity
          </SortableTH>
          <SortableTH sortKey="package" sort={sort} onSort={setSort}>
            Package
          </SortableTH>
          <TH>Current → recommended</TH>
          <TH className="hidden md:table-cell">Advisories</TH>
          <TH>Command</TH>
        </tr>
      </THead>
      <TBody>
        {sorted.map((u) => (
          <TR key={`${u.manifest}|${u.package.name}`}>
            <TD>
              <SeverityBadge severity={u.severity} />
            </TD>
            <TD>
              <div className="font-medium">{u.package.name}</div>
              <div className="text-xs text-muted-foreground">
                {u.manifest} · {u.direct ? "direct" : "transitive"}
              </div>
            </TD>
            <TD className="whitespace-nowrap">
              <code className="text-xs">{u.package.version}</code> → <code className="text-xs">{u.recommended || "—"}</code>{" "}
              <BumpBadge bump={u.bump} />
            </TD>
            <TD className="hidden text-xs md:table-cell">
              <span className="font-mono">{u.advisories.join(", ")}</span>
            </TD>
            <TD>{u.advice ? <CopyButton text={u.advice} label="Copy" ariaLabel={`Copy upgrade command for ${u.package.name}`} /> : <span className="text-muted-foreground">—</span>}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function Runtimes({ runtimes }: { runtimes: RepoDetail["runtimes"] }) {
  const { sorted, sort, setSort } = useClientSort(runtimes, RUNTIME_SORT);
  if (runtimes.length === 0) return <EmptyState title="No runtimes detected" />;
  return (
    <Table>
      <caption className="sr-only">Runtimes</caption>
      <THead>
        <tr>
          <SortableTH sortKey="runtime" sort={sort} onSort={setSort}>
            Runtime
          </SortableTH>
          <SortableTH sortKey="support" sort={sort} onSort={setSort}>
            Support
          </SortableTH>
          <SortableTH sortKey="eol" sort={sort} onSort={setSort}>
            End of life
          </SortableTH>
          <TH className="hidden sm:table-cell">Declared in</TH>
          <TH>Latest</TH>
        </tr>
      </THead>
      <TBody>
        {sorted.map((r) => (
          <TR key={`${r.name}|${r.origin}`}>
            <TD className="font-medium">
              {r.name} {r.version}
            </TD>
            <TD>
              <SupportBadge status={r.status} />
            </TD>
            <TD>{r.eol_date ?? "—"}</TD>
            <TD className="hidden sm:table-cell">
              <code className="text-xs">{r.origin}</code>
              {r.via ? <span className="text-xs text-muted-foreground"> ({r.via})</span> : null}
            </TD>
            <TD className="whitespace-nowrap text-xs">
              {r.latest_patch ?? "—"} / cycle {r.latest_cycle ?? "—"}
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function BranchScanDialog({
  open,
  onOpenChange,
  onScan,
  initial,
  owner,
  name,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onScan: (branch: string, force: boolean) => void;
  initial: string;
  owner: string;
  name: string;
}) {
  const [branch, setBranch] = React.useState(initial);
  const [force, setForce] = React.useState(false);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            onScan(branch.trim(), force);
            onOpenChange(false);
          }}
        >
          <DialogHeader>
            <DialogTitle>Scan another branch</DialogTitle>
            <DialogDescription>Runs a one-off scan of this repository on the given branch. The target keeps its configured branch.</DialogDescription>
          </DialogHeader>
          <Field id="scan-branch" label="Branch">
            <BranchPicker id="scan-branch" owner={owner} name={name} value={branch} onChange={setBranch} />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <Checkbox checked={force} onChange={(e) => setForce(e.target.checked)} /> Rescan even if the HEAD commit is unchanged
          </label>
          <DialogFooter>
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={!branch.trim()}>
              Scan {branch.trim() ? <code className="text-xs">{branch.trim()}</code> : null}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

type RepoRec = RepoDetail["repo"];

/** Where the primary branch scanned for a repo comes from. */
function scanBranchSource(repo: RepoRec, configBranch?: string) {
  if (repo.scan_branch) return { branch: repo.scan_branch, source: "custom" as const };
  if (configBranch) return { branch: configBranch, source: "config" as const };
  return { branch: repo.default_branch || repo.ref, source: "default" as const };
}

function ScanBranchDialog({
  open,
  onOpenChange,
  repo,
  configBranch,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  repo: RepoRec;
  configBranch?: string;
}) {
  const save = useSetScanBranch();
  const [branch, setBranch] = React.useState(repo.scan_branch ?? "");
  const fallback = configBranch ? `${configBranch} (from config)` : `${repo.default_branch || repo.ref} (default branch)`;
  const submit = (b: string) =>
    save.mutate(
      { owner: repo.owner, name: repo.name, branch: b },
      {
        onSuccess: () => {
          toast.success(b ? `${repo.full_name} will scan ${b}` : `${repo.full_name} is back to ${fallback}`, {
            description: "Applies from the next scan.",
          });
          onOpenChange(false);
        },
        onError: (err) => toast.error(errorMessage(err)),
      },
    );
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            submit(branch.trim());
          }}
        >
          <DialogHeader>
            <DialogTitle>Primary scan branch</DialogTitle>
            <DialogDescription>
              Branch scanned for {repo.full_name} by every scan of its target. If the repository does not have it, the scan
              skips it and uses the default branch ({repo.default_branch || repo.ref}). Reset goes back to {fallback}.
            </DialogDescription>
          </DialogHeader>
          <Field id="primary-branch" label="Branch">
            <BranchPicker id="primary-branch" owner={repo.owner} name={repo.name} value={branch} onChange={setBranch} />
          </Field>
          <DialogFooter className="sm:justify-between">
            <Button
              variant="ghost"
              disabled={!repo.scan_branch || save.isPending}
              onClick={() => submit("")}
              title={`Use ${fallback}`}
            >
              Reset
            </Button>
            <div className="flex flex-col-reverse gap-2 sm:flex-row">
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={!branch.trim() || branch.trim() === repo.scan_branch || save.isPending}>
                Save
              </Button>
            </div>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RepoDetailPage() {
  const { owner, name } = route.useParams();
  const { branch = "" } = route.useSearch();
  const navigate = route.useNavigate();
  const q = useQuery(repoQuery(owner, name, branch));
  const targets = useQuery(targetsQuery());
  const scan = useScan();
  const [branchOpen, setBranchOpen] = React.useState(false);
  const [primaryOpen, setPrimaryOpen] = React.useState(false);

  if (q.isPending)
    return (
      <div className="flex flex-col gap-4" aria-busy="true" aria-label="Loading repository">
        <Skeleton className="h-8 w-1/3" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const { repo, findings, runtimes, upgrade_plan, branches, config_branch } = q.data;
  const scanBranch = scanBranchSource(repo, config_branch);
  const pending = repo.last_ref && scanBranch.branch !== repo.last_ref;
  const shown = branches.find((b) => (branch ? b.name === branch : b.primary));
  const target = targets.data?.items.find((t) => t.id === repo.target_id);
  const req = { target_id: repo.target_id, repo: repo.full_name };

  return (
    <>
      <Link to="/repos" className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ChevronLeft aria-hidden className="size-4" /> Repositories
      </Link>
      <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <h1 className="break-words text-xl font-semibold tracking-tight sm:text-2xl">{repo.full_name}</h1>
          <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
            <ExtLink href={repoUrl(repo.full_name, repo.html_url)}>Open on {repo.host ?? "GitHub"}</ExtLink>
            {branches.length > 1 ? (
              <label className="inline-flex items-center gap-1">
                <GitBranch aria-hidden className="size-3" />
                <span className="sr-only">Branch</span>
                <NativeSelect
                  className="h-7 w-auto py-0 text-sm"
                  value={branch}
                  onChange={(e) => void navigate({ search: e.target.value ? { branch: e.target.value } : {} })}
                >
                  {branches.map((b) => (
                    <option key={b.name} value={b.primary ? "" : b.name}>
                      {b.name}
                      {b.primary ? " (primary)" : ""} — {Object.values(b.open_by_severity).reduce((n, c) => n + c, 0)} open
                    </option>
                  ))}
                </NativeSelect>
              </label>
            ) : (
              <span className="inline-flex items-center gap-1">
                <GitBranch aria-hidden className="size-3" /> {repo.ref || repo.default_branch}
              </span>
            )}
            <span className="inline-flex items-center gap-1">
              Scans{" "}
              <code className="text-xs text-foreground">{scanBranch.branch}</code>
              <Badge
                variant={scanBranch.source === "custom" ? "info" : scanBranch.source === "config" ? "purple" : "outline"}
                title={scanBranch.source === "config" ? "Set by the target's branch_overrides" : undefined}
              >
                {scanBranch.source}
              </Badge>
              {pending ? (
                <span className="text-xs" title={`The last scan used ${repo.last_ref}`}>
                  (last scan: {repo.last_ref})
                </span>
              ) : null}
              <Button
                variant="ghost"
                size="sm"
                className="h-6 px-1.5"
                aria-label="Change the primary scan branch"
                onClick={() => setPrimaryOpen(true)}
              >
                <Pencil aria-hidden className="size-3" />
              </Button>
            </span>
            <span>Target: {target?.label ?? `#${repo.target_id}`}</span>
            <span>
              Last scan: <RelativeTime value={repo.last_scanned_at} fallback="never" />
            </span>
            {(shown?.head_sha ?? repo.last_head_sha) ? (
              <code className="text-xs">{(shown?.head_sha ?? repo.last_head_sha ?? "").slice(0, 10)}</code>
            ) : null}
          </div>
          <div className="mt-2">
            <SeverityCounts counts={shown?.open_by_severity ?? repo.open_by_severity} />
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => scan.mutate(req, `Scan of ${repo.full_name}`)}>
            <Play aria-hidden /> Scan
          </Button>
          <Button variant="outline" onClick={() => scan.mutate({ ...req, force: true }, `Forced rescan of ${repo.full_name}`)}>
            <RefreshCw aria-hidden /> Force rescan
          </Button>
          <Button variant="outline" onClick={() => setBranchOpen(true)}>
            <GitBranch aria-hidden /> Other branch…
          </Button>
        </div>
      </div>
      {/* Reviews are of the primary branch only. */}
      {branch ? null : <AgentReviewPanel owner={owner} name={name} htmlUrl={repo.html_url} />}
      <Tabs defaultValue="plan">
        <TabsList>
          <TabsTrigger value="plan">Upgrade plan ({upgrade_plan.length})</TabsTrigger>
          <TabsTrigger value="runtimes">Runtimes ({runtimes.length})</TabsTrigger>
          <TabsTrigger value="findings">Findings ({findings.length})</TabsTrigger>
        </TabsList>
        <TabsContent value="plan">
          <UpgradePlan plan={upgrade_plan} />
        </TabsContent>
        <TabsContent value="runtimes">
          <Runtimes runtimes={runtimes} />
        </TabsContent>
        <TabsContent value="findings">
          {findings.length ? (
            <FindingsTable
              findings={findings}
              showRepo={false}
              caption={`Findings in ${repo.full_name}`}
              initialSort={{ key: "severity", order: "desc" }}
            />
          ) : (
            <EmptyState title="No findings" description="This repository has no known vulnerable dependencies." />
          )}
        </TabsContent>
      </Tabs>
      {primaryOpen ? (
        <ScanBranchDialog open onOpenChange={setPrimaryOpen} repo={repo} configBranch={config_branch} />
      ) : null}
      <BranchScanDialog
        open={branchOpen}
        onOpenChange={setBranchOpen}
        owner={owner}
        name={name}
        initial={repo.ref || repo.default_branch || ""}
        onScan={(branch, force) => scan.mutate({ ...req, branch: branch || undefined, force }, `Scan of ${repo.full_name}@${branch || "default"}`)}
      />
    </>
  );
}

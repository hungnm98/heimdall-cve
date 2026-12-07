import { useQuery } from "@tanstack/react-query";
import { Ban, KeyRound, Plus, Trash2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { ApiError, errorMessage } from "@/api/problem";
import { mcpTokensQuery, useCreateMCPToken, useDeleteMCPToken, useRevokeMCPToken } from "@/api/queries";
import type { MCPToken, MCPTokenCreated, MCPTokenStatus } from "@/api/types";
import { CopyButton, EmptyState, ErrorState, Field, RelativeTime, TableSkeleton } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input, NativeSelect } from "@/components/ui/input";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";

const EXPIRY_DAYS = [7, 30, 90, 180, 365];

function CreateToken({ onCreated }: { onCreated: (t: MCPTokenCreated) => void }) {
  const create = useCreateMCPToken();
  const [name, setName] = React.useState("");
  const [days, setDays] = React.useState(30);
  const fields = create.error instanceof ApiError ? create.error.fields : undefined;
  return (
    <form
      aria-label="Create an MCP token"
      className="flex flex-col gap-3 sm:flex-row sm:items-start"
      onSubmit={(e) => {
        e.preventDefault();
        create.mutate(
          { name: name.trim(), expires_in_days: days },
          {
            onSuccess: (t) => {
              setName("");
              onCreated(t);
            },
            onError: (err) => {
              // Field errors show under the fields; anything else as a toast.
              if (!(err instanceof ApiError && Object.keys(err.fields).length)) toast.error(errorMessage(err));
            },
          },
        );
      }}
    >
      <Field id="mcp-token-name" label="Name" hint="Who uses it, e.g. claude-code-alice. Shown in the audit log as mcp:<name>." error={fields?.name} className="sm:w-80">
        <Input required maxLength={64} value={name} onChange={(e) => setName(e.target.value)} placeholder="claude-code-alice" />
      </Field>
      <Field id="mcp-token-expiry" label="Expires after" error={fields?.expires_in_days} className="sm:w-40">
        <NativeSelect value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {EXPIRY_DAYS.map((d) => (
            <option key={d} value={d}>
              {d} days
            </option>
          ))}
        </NativeSelect>
      </Field>
      <Button type="submit" className="sm:mt-6" disabled={create.isPending}>
        <Plus aria-hidden /> Create token
      </Button>
    </form>
  );
}

function NewToken({ token, onDone }: { token: MCPTokenCreated; onDone: () => void }) {
  return (
    <div role="status" className="flex flex-col gap-2 rounded-md border border-emerald-300 bg-emerald-50 p-4 text-sm dark:border-emerald-800 dark:bg-emerald-950">
      <p className="font-medium">
        Token <span className="font-semibold">{token.name}</span> created. Copy it now: it is not shown again.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <code className="break-all rounded bg-background px-2 py-1 text-xs">{token.token}</code>
        <CopyButton text={token.token} ariaLabel="Copy the token" />
      </div>
      <p className="text-muted-foreground">
        Connect an agent to <code className="text-xs">heimdall mcp --transport http</code> with the header{" "}
        <code className="text-xs">Authorization: Bearer &lt;token&gt;</code>, for example:
      </p>
      <code className="block break-all rounded bg-background px-2 py-1 text-xs">
        claude mcp add --transport http heimdall https://&lt;mcp-host&gt;/mcp --header "Authorization: Bearer {token.token}"
      </code>
      <div>
        <Button size="sm" variant="outline" onClick={onDone}>
          Done
        </Button>
      </div>
    </div>
  );
}

const STATUS_BADGE: Record<MCPTokenStatus, { label: string; variant: "secondary" | "destructive" | "outline" }> = {
  active: { label: "Active", variant: "secondary" },
  expired: { label: "Expired", variant: "outline" },
  revoked: { label: "Revoked", variant: "destructive" },
};

type Pending = { action: "revoke" | "delete"; token: MCPToken } | null;

/** MCP tokens: bearer tokens with an expiry for `heimdall mcp --transport http`. */
export function MCPTokens() {
  const q = useQuery(mcpTokensQuery());
  const revoke = useRevokeMCPToken();
  const del = useDeleteMCPToken();
  const [created, setCreated] = React.useState<MCPTokenCreated | null>(null);
  const [pending, setPending] = React.useState<Pending>(null);
  const t = pending?.token;
  const onDone = (msg: string) => ({
    onSuccess: () => {
      toast.success(msg);
      setPending(null);
    },
    onError: (err: unknown) => toast.error(errorMessage(err)),
  });
  return (
    <div className="flex flex-col gap-5">
      <CreateToken onCreated={setCreated} />
      {created ? <NewToken token={created} onDone={() => setCreated(null)} /> : null}
      {q.isPending ? (
        <TableSkeleton rows={3} cols={6} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data.items.length === 0 ? (
        <EmptyState icon={KeyRound} title="No MCP tokens" description="Create one to connect an AI agent over HTTP." />
      ) : (
        <Table>
          <caption className="sr-only">MCP tokens</caption>
          <THead>
            <tr>
              <TH>Name</TH>
              <TH>Status</TH>
              <TH className="hidden xl:table-cell">Token</TH>
              <TH className="hidden lg:table-cell">Created</TH>
              <TH>Expires</TH>
              <TH className="hidden sm:table-cell">Last used</TH>
              <TH className="text-right">Actions</TH>
            </tr>
          </THead>
          <TBody>
            {q.data.items.map((tok) => {
              const badge = STATUS_BADGE[tok.status];
              return (
                <TR key={tok.id}>
                  <TD className="font-medium">{tok.name}</TD>
                  <TD>
                    <Badge variant={badge.variant} title={tok.revoked_at ? `Revoked by ${tok.revoked_by ?? "?"}` : undefined}>
                      {badge.label}
                    </Badge>
                  </TD>
                  <TD className="hidden xl:table-cell">
                    <code className="text-xs">{tok.prefix}…</code>
                  </TD>
                  <TD className="hidden whitespace-nowrap lg:table-cell">
                    <RelativeTime value={tok.created_at} /> <span className="text-muted-foreground">by {tok.created_by}</span>
                  </TD>
                  <TD className="whitespace-nowrap">
                    <RelativeTime value={tok.expires_at} />
                  </TD>
                  <TD className="hidden sm:table-cell">
                    <RelativeTime value={tok.last_used_at} fallback="never" />
                  </TD>
                  <TD className="whitespace-nowrap text-right">
                    <span className="inline-flex gap-1">
                      {tok.status === "active" ? (
                        <Button size="icon" variant="ghost" onClick={() => setPending({ action: "revoke", token: tok })} aria-label={`Revoke ${tok.name}`} title="Revoke">
                          <Ban aria-hidden />
                        </Button>
                      ) : null}
                      <Button size="icon" variant="ghost" onClick={() => setPending({ action: "delete", token: tok })} aria-label={`Delete ${tok.name}`} title="Delete">
                        <Trash2 aria-hidden />
                      </Button>
                    </span>
                  </TD>
                </TR>
              );
            })}
          </TBody>
        </Table>
      )}
      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={`${pending?.action === "delete" ? "Delete" : "Revoke"} ${t?.name ?? "token"}?`}
        description={
          pending?.action === "delete"
            ? "The token is removed from the list for good" +
              (t?.status === "active" ? " and agents using it are refused from their next request." : ".") +
              " The audit log keeps the record. This cannot be undone."
            : "Agents using it are refused from their next request (a separate heimdall mcp process within 15 seconds). It stays listed as revoked. This cannot be undone."
        }
        confirmLabel={pending?.action === "delete" ? "Delete" : "Revoke"}
        destructive
        pending={revoke.isPending || del.isPending}
        onConfirm={() => {
          if (!pending) return;
          if (pending.action === "delete") del.mutate(pending.token.id, onDone(`Deleted ${pending.token.name}`));
          else revoke.mutate(pending.token.id, onDone(`Revoked ${pending.token.name}`));
        }}
      />
    </div>
  );
}

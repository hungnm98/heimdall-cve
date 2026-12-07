import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Send, Trash2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { errorMessage } from "@/api/problem";
import { channelsQuery, metaQuery, useDeleteChannel, useTestChannel } from "@/api/queries";
import type { NotificationChannel } from "@/api/types";
import { EmptyState, ErrorState, RelativeTime, TableSkeleton } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ConfirmDialog, Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { ChannelForm, EVENT_LABELS } from "./channel-form";

type Editing = { mode: "create" } | { mode: "edit"; channel: NotificationChannel } | null;

const NO_KEY = "Needs a master key (HEIMDALL_MASTER_KEY) to store webhook URLs encrypted";

/** Slack channels (Incoming Webhooks) managed in the UI, as opposed to notifiers from the config file. */
export function NotificationChannels() {
  const q = useQuery(channelsQuery());
  const meta = useQuery(metaQuery());
  const test = useTestChannel();
  const del = useDeleteChannel();
  const [editing, setEditing] = React.useState<Editing>(null);
  const [deleting, setDeleting] = React.useState<NotificationChannel | null>(null);
  const [testing, setTesting] = React.useState<number | null>(null);
  // Unknown until /meta answers: keep writes disabled rather than flash them enabled.
  const writable = meta.data?.secrets_enabled ?? false;

  const runTest = (c: NotificationChannel) => {
    setTesting(c.id);
    test.mutate(c.id, {
      onSuccess: () => toast.success(`Test message sent to ${c.name}`),
      onError: (err) => toast.error(`${c.name}: ${errorMessage(err)}`),
      onSettled: () => setTesting(null),
    });
  };

  const addButton = (
    <Button onClick={() => setEditing({ mode: "create" })} disabled={!writable} title={writable ? undefined : NO_KEY}>
      <Plus aria-hidden /> Add Slack channel
    </Button>
  );
  const items = q.data?.items ?? [];

  return (
    <section aria-labelledby="nc-heading" className="grid gap-3">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 id="nc-heading" className="text-base font-semibold">
            Slack channels
          </h2>
          <p className="text-sm text-muted-foreground">Slack Incoming Webhooks managed here. Webhook URLs are write-only and stored encrypted.</p>
        </div>
        {items.length ? addButton : null}
      </div>
      {meta.data && !writable ? (
        <p role="status" className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100">
          Adding and editing channels is disabled: the server has no master key (<code>HEIMDALL_MASTER_KEY</code>), which is needed to store webhook URLs
          encrypted. Existing channels can still be listed and deleted.
        </p>
      ) : null}
      {q.isPending ? (
        <TableSkeleton rows={2} cols={5} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : items.length === 0 ? (
        <EmptyState title="No Slack channels" description="Add a Slack Incoming Webhook to get alerts in a channel." action={addButton} />
      ) : (
        <Table>
          <caption className="sr-only">Slack channels managed in the UI</caption>
          <THead>
            <tr>
              <TH>Name</TH>
              <TH className="hidden sm:table-cell">Channel</TH>
              <TH className="hidden md:table-cell">Events</TH>
              <TH>Status</TH>
              <TH className="hidden xl:table-cell">Webhook</TH>
              <TH className="hidden xl:table-cell">Updated</TH>
              <TH className="text-right">Actions</TH>
            </tr>
          </THead>
          <TBody>
            {items.map((c) => (
              <TR key={c.id}>
                <TD className="whitespace-nowrap font-medium">{c.name}</TD>
                <TD className="hidden sm:table-cell">{c.channel_label || <span className="text-muted-foreground">—</span>}</TD>
                <TD className="hidden md:table-cell">
                  {c.events.length ? (
                    <span className="flex flex-wrap gap-1">
                      {c.events.map((e) => (
                        <Badge key={e} variant="outline">
                          {EVENT_LABELS[e] ?? e}
                        </Badge>
                      ))}
                    </span>
                  ) : (
                    <span className="text-xs text-muted-foreground">All events</span>
                  )}
                </TD>
                <TD>{c.enabled ? <Badge variant="success">Enabled</Badge> : <Badge variant="secondary">Disabled</Badge>}</TD>
                <TD className="hidden xl:table-cell">
                  <code className="text-xs" title={`Fingerprint: ${c.webhook_fingerprint} (not reversible)`}>
                    {c.webhook_fingerprint.replace(/^sha256:/, "").slice(0, 8)}
                  </code>
                </TD>
                <TD className="hidden xl:table-cell">
                  <RelativeTime value={c.updated_at} />
                </TD>
                <TD>
                  <div className="flex justify-end gap-1">
                    <Button size="sm" variant="outline" onClick={() => runTest(c)} disabled={testing === c.id} aria-label={`Send a test message to ${c.name}`}>
                      <Send aria-hidden /> <span className="hidden xl:inline">{testing === c.id ? "Sending…" : "Test"}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={!writable}
                      onClick={() => setEditing({ mode: "edit", channel: c })}
                      aria-label={`Edit ${c.name}`}
                      title={writable ? undefined : NO_KEY}
                    >
                      <Pencil aria-hidden />
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setDeleting(c)} aria-label={`Delete ${c.name}`}>
                      <Trash2 aria-hidden />
                    </Button>
                  </div>
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}

      <Dialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editing?.mode === "edit" ? `Edit ${editing.channel.name}` : "Add Slack channel"}</DialogTitle>
            <DialogDescription>
              {editing?.mode === "edit" ? "Change the settings or replace the webhook URL." : "Send Heimdall alerts to a Slack channel through an Incoming Webhook."}
            </DialogDescription>
          </DialogHeader>
          {editing ? (
            <ChannelForm
              key={editing.mode === "edit" ? editing.channel.id : "new"}
              channel={editing.mode === "edit" ? editing.channel : undefined}
              onDone={() => setEditing(null)}
              onCancel={() => setEditing(null)}
            />
          ) : null}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete ${deleting?.name ?? "channel"}?`}
        description="Heimdall stops posting to this channel and the encrypted webhook URL is deleted. This cannot be undone."
        confirmLabel="Delete"
        destructive
        pending={del.isPending}
        onConfirm={() =>
          deleting &&
          del.mutate(deleting.id, {
            onSuccess: () => {
              toast.success(`Deleted ${deleting.name}`);
              setDeleting(null);
            },
            onError: (err) => {
              toast.error(errorMessage(err));
              setDeleting(null);
            },
          })
        }
      />
    </section>
  );
}

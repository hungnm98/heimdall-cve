import * as React from "react";
import { toast } from "sonner";
import { ApiError, errorMessage, splitFieldErrors } from "@/api/problem";
import { useSaveChannel } from "@/api/queries";
import type { EventType, NotificationChannel, NotificationChannelInput } from "@/api/types";
import { Field } from "@/components/common";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/misc";

export const EVENT_LABELS: Record<EventType, string> = {
  "scan.summary": "Scan summary",
  "finding.new": "New findings",
  "finding.sla_breached": "SLA breaches",
  "runtime.eol_soon": "Runtimes near end of life",
  "agent.message": "Agent messages",
};
const EVENTS = Object.keys(EVENT_LABELS) as EventType[];

const FIELDS = ["name", "webhook_url", "channel_label", "events", "enabled"];

interface State {
  name: string;
  webhook_url: string;
  channel_label: string;
  events: EventType[];
  enabled: boolean;
}

/** Builds the request body. An empty webhook URL is omitted so the server keeps the current one. */
export function toChannelInput(s: State): NotificationChannelInput {
  const body: NotificationChannelInput = {
    name: s.name.trim(),
    type: "slack-webhook",
    channel_label: s.channel_label.trim(),
    events: EVENTS.filter((e) => s.events.includes(e)),
    enabled: s.enabled,
  };
  if (s.webhook_url.trim() !== "") body.webhook_url = s.webhook_url.trim();
  return body;
}

export function ChannelForm({
  channel,
  onDone,
  onCancel,
}: {
  channel?: NotificationChannel;
  onDone: () => void;
  onCancel: () => void;
}) {
  const editing = channel !== undefined;
  const [s, setS] = React.useState<State>(() => ({
    name: channel?.name ?? "",
    webhook_url: "", // write-only: never pre-filled
    channel_label: channel?.channel_label ?? "",
    events: channel?.events ?? [],
    enabled: channel?.enabled ?? true,
  }));
  const [errors, setErrors] = React.useState<Record<string, string>>({});
  const save = useSaveChannel();
  const set = <K extends keyof State>(k: K, v: State[K]) => setS((p) => ({ ...p, [k]: v }));
  const toggle = (e: EventType, on: boolean) => set("events", on ? [...s.events, e] : s.events.filter((x) => x !== e));

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!s.name.trim()) errs.name = "Enter a name.";
    if (!editing && !s.webhook_url.trim()) errs.webhook_url = "Enter the Slack webhook URL.";
    setErrors(errs);
    if (Object.keys(errs).length) return;
    save.mutate(
      { id: channel?.id, body: toChannelInput(s) },
      {
        onSuccess: (c) => {
          toast.success(editing ? `Saved ${c.name}` : `Created ${c.name}`);
          onDone();
        },
        onError: (err) => {
          const { fields } = splitFieldErrors(err, FIELDS);
          setErrors(fields);
          // Field errors show under the fields; anything else as a toast.
          if (!(err instanceof ApiError) || Object.keys(fields).length === 0) toast.error(errorMessage(err));
        },
      },
    );
  };

  return (
    <form onSubmit={submit} noValidate className="grid gap-4" autoComplete="off" aria-label={editing ? `Edit ${channel.name}` : "Add Slack channel"}>
      <Field id="nc-name" label="Name" error={errors.name} hint="Identifies the channel in Heimdall, e.g. security-alerts.">
        <Input value={s.name} onChange={(e) => set("name", e.target.value)} maxLength={64} placeholder="security-alerts" />
      </Field>
      <Field
        id="nc-webhook"
        label="Webhook URL"
        error={errors.webhook_url}
        hint={
          editing
            ? `Write-only. Current URL: ${channel.webhook_fingerprint}. Leave empty to keep the current URL.`
            : "Write-only: stored encrypted and never shown again. Starts with https://hooks.slack.com/."
        }
      >
        <Input
          type="password"
          value={s.webhook_url}
          onChange={(e) => set("webhook_url", e.target.value)}
          placeholder={editing ? "Leave empty to keep the current URL" : "https://hooks.slack.com/services/…"}
          autoComplete="off"
          spellCheck={false}
        />
      </Field>
      <Field id="nc-label" label="Channel label" error={errors.channel_label} hint="Display only, e.g. #security.">
        <Input value={s.channel_label} onChange={(e) => set("channel_label", e.target.value)} maxLength={80} placeholder="#security" />
      </Field>
      <fieldset className="grid gap-2" aria-describedby={errors.events ? "nc-events-error" : "nc-events-hint"}>
        <legend className="mb-1 text-sm font-medium">Events</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {EVENTS.map((ev) => (
            <label key={ev} className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="size-4 accent-primary" checked={s.events.includes(ev)} onChange={(e) => toggle(ev, e.target.checked)} />
              {EVENT_LABELS[ev]}
            </label>
          ))}
        </div>
        <p id="nc-events-hint" className="text-xs text-muted-foreground">
          None checked = all events.
        </p>
        {errors.events ? (
          <p id="nc-events-error" className="text-xs font-medium text-destructive">
            {errors.events}
          </p>
        ) : null}
      </fieldset>
      <div className="flex items-center gap-3">
        <Switch id="nc-enabled" checked={s.enabled} onCheckedChange={(v) => set("enabled", v)} />
        <label htmlFor="nc-enabled" className="text-sm font-medium">
          Enabled
        </label>
      </div>
      <DialogFooter>
        <Button variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={save.isPending}>
          {save.isPending ? "Saving…" : editing ? "Save changes" : "Add channel"}
        </Button>
      </DialogFooter>
    </form>
  );
}

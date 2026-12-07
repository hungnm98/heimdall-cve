/**
 * Mock of the notification channels API (Slack Incoming Webhooks managed in the UI).
 * Mirrors the server: CSRF guard, validation with problem `fields`, 503 without a master key.
 */
import { http, HttpResponse, type JsonBodyType } from "msw";
import type { EventType, NotificationChannel, NotificationChannelInput } from "@/api/types";
import { MockProblem, mockConfig } from "./db";
import { ACTOR, iso } from "./fixtures";

const p = (path: string) => `*/api/v1${path}`;

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const EVENTS: readonly EventType[] = ["scan.summary", "finding.new", "finding.sla_breached", "runtime.eol_soon", "agent.message"];
const SLACK_PREFIX = "https://hooks.slack.com/";

let channels: NotificationChannel[] = [];
let nextId = 1;

/** A short, non-reversible stand-in for the server's fingerprint of the URL. */
function fingerprint(url: string) {
  let h = 2166136261;
  for (let i = 0; i < url.length; i++) h = Math.imul(h ^ url.charCodeAt(i), 16777619);
  return `sha256:${(h >>> 0).toString(16).padStart(8, "0")}`;
}

function seed(): NotificationChannel[] {
  const day = 24 * 3600_000;
  const at = (d: number) => iso(Date.now() - d * day);
  return [
    { id: 1, name: "security-alerts", type: "slack-webhook", channel_label: "#security", events: ["finding.new", "finding.sla_breached"], enabled: true,
      webhook_fingerprint: fingerprint("https://hooks.slack.com/services/T000/B001/security"), created_by: ACTOR, created_at: at(30), updated_at: at(3) },
    { id: 2, name: "weekly-digest", type: "slack-webhook", channel_label: "#eng-digest", events: ["scan.summary"], enabled: false,
      webhook_fingerprint: fingerprint("https://hooks.slack.com/services/T000/B002/digest"), created_by: ACTOR, created_at: at(60), updated_at: at(20) },
  ];
}

export function resetChannels() {
  channels = seed();
  nextId = 10;
}
resetChannels();

/** The current mock channels (tests). */
export const mockChannels = () => channels;

function csrf(request: Request) {
  if (request.headers.get("X-Heimdall-Request") !== "1" || !(request.headers.get("Content-Type") ?? "").startsWith("application/json"))
    throw new MockProblem(403, "Forbidden", "Writes require Content-Type: application/json and X-Heimdall-Request: 1");
}

async function handle(fn: () => JsonBodyType | undefined | Promise<JsonBodyType | undefined>, status = 200): Promise<Response> {
  try {
    const out = await fn();
    if (status === 204) return new HttpResponse(null, { status });
    return HttpResponse.json(out as JsonBodyType, { status });
  } catch (e) {
    if (!(e instanceof MockProblem)) throw e;
    return HttpResponse.json(
      { type: "about:blank", title: e.title, status: e.status, detail: e.detail, fields: e.fields },
      { status: e.status, headers: { "Content-Type": "application/problem+json" } },
    );
  }
}

async function bodyOf(request: Request): Promise<NotificationChannelInput> {
  try {
    return (await request.json()) as NotificationChannelInput;
  } catch {
    throw new MockProblem(400, "Bad Request", "Request body must be JSON");
  }
}

function find(id: number) {
  const c = channels.find((x) => x.id === id);
  if (!c) throw new MockProblem(404, "Not Found", `notification channel ${id} not found`);
  return c;
}

function validate(input: NotificationChannelInput, current?: NotificationChannel) {
  if (!mockConfig.secretsEnabled)
    throw new MockProblem(503, "Service Unavailable", "Secrets are disabled: no master key is configured");
  const fields: Record<string, string> = {};
  const name = (input.name ?? "").trim();
  if (!NAME_RE.test(name)) fields.name = "letters, digits, '.', '_' and '-', at most 64, starting with a letter or digit";
  if (input.type !== "slack-webhook") fields.type = "must be slack-webhook";
  if (input.webhook_url === undefined || input.webhook_url === "") {
    if (!current) fields.webhook_url = "required";
  } else if (!input.webhook_url.startsWith(SLACK_PREFIX)) fields.webhook_url = `must start with ${SLACK_PREFIX}`;
  if ((input.channel_label ?? "").length > 80) fields.channel_label = "at most 80 characters";
  if ((input.events ?? []).some((e) => !EVENTS.includes(e))) fields.events = `must be ${EVENTS.join(", ")}`;
  if (Object.keys(fields).length) throw new MockProblem(400, "Bad Request", "Validation failed", fields);
  if (channels.some((c) => c.name === name && c.id !== current?.id))
    throw new MockProblem(409, "Conflict", `notification channel "${name}" already exists`);
  return name;
}

export const channelHandlers = [
  http.get(p("/notification-channels"), () =>
    handle(() => ({ items: [...channels].sort((a, b) => a.name.localeCompare(b.name)) })),
  ),
  http.post(p("/notification-channels"), async ({ request }) =>
    handle(async () => {
      csrf(request);
      const input = await bodyOf(request);
      const name = validate(input);
      const now = iso(Date.now());
      const c: NotificationChannel = {
        id: nextId++, name, type: "slack-webhook", channel_label: input.channel_label ?? "", events: [...new Set(input.events ?? [])],
        enabled: input.enabled, webhook_fingerprint: fingerprint(input.webhook_url!), created_by: ACTOR, created_at: now, updated_at: now,
      };
      channels.push(c);
      return c;
    }, 201),
  ),
  http.patch(p("/notification-channels/:id"), async ({ request, params }) =>
    handle(async () => {
      csrf(request);
      const c = find(Number(params.id));
      const input = await bodyOf(request);
      c.name = validate(input, c);
      c.channel_label = input.channel_label ?? "";
      c.events = [...new Set(input.events ?? [])];
      c.enabled = input.enabled;
      if (input.webhook_url) c.webhook_fingerprint = fingerprint(input.webhook_url);
      c.updated_at = iso(Date.now());
      return c;
    }),
  ),
  http.delete(p("/notification-channels/:id"), ({ request, params }) =>
    handle(() => {
      csrf(request);
      const c = find(Number(params.id));
      channels = channels.filter((x) => x !== c);
      return undefined;
    }, 204),
  ),
  http.post(p("/notification-channels/:id/test"), ({ request, params }) =>
    handle(() => {
      csrf(request);
      const c = find(Number(params.id));
      if (c.name.includes("broken")) throw new MockProblem(502, "Bad Gateway", "Slack answered 404 no_service");
      return undefined;
    }, 204),
  ),
];

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http } from "msw";
import { afterEach, describe, expect, it } from "vitest";
import { mockChannels } from "@/mocks/channels";
import { mockConfig } from "@/mocks/db";
import { server } from "@/mocks/node";
import { renderApp } from "@/test/render";

const TABLE = "Slack channels managed in the UI";

async function open() {
  const user = userEvent.setup();
  renderApp("/settings?tab=notifiers");
  const table = await screen.findByRole("table", { name: TABLE });
  // Writes stay disabled until /meta says secrets are enabled.
  if (mockConfig.secretsEnabled) await waitFor(() => expect(screen.getByRole("button", { name: /Add Slack channel/ })).toBeEnabled());
  return { user, table };
}

describe("Slack notification channels", () => {
  afterEach(() => {
    mockConfig.secretsEnabled = true;
  });

  it("lists the channels next to the config-file notifiers", async () => {
    const { table } = await open();
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getAllByRole("cell")[0]!.textContent)).toEqual(["security-alerts", "weekly-digest"]);
    expect(within(rows[0]!).getByText("#security")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("New findings")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("SLA breaches")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Enabled")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("Disabled")).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Notifiers defined in the config file" })).toBeInTheDocument();
  });

  it("creates a channel after showing a server field error", async () => {
    const { user } = await open();
    await user.click(await screen.findByRole("button", { name: /Add Slack channel/ }));
    const dialog = await screen.findByRole("dialog");
    const url = within(dialog).getByLabelText("Webhook URL");
    expect(url).toHaveAttribute("type", "password");
    expect(url).toHaveAttribute("autocomplete", "off");

    await user.type(within(dialog).getByLabelText("Name"), "on-call");
    await user.type(url, "https://example.com/hook");
    await user.click(within(dialog).getByRole("button", { name: "Add channel" }));
    expect(await within(dialog).findByText("must start with https://hooks.slack.com/")).toBeInTheDocument();
    expect(url).toHaveAttribute("aria-invalid", "true");

    await user.clear(url);
    await user.type(url, "https://hooks.slack.com/services/T1/B2/abc");
    await user.type(within(dialog).getByLabelText("Channel label"), "#on-call");
    await user.click(within(dialog).getByLabelText("Runtimes near end of life"));
    await user.click(within(dialog).getByRole("button", { name: "Add channel" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(await screen.findByText("Created on-call")).toBeInTheDocument();
    const row = (await within(screen.getByRole("table", { name: TABLE }).querySelector("tbody")!).findByText("on-call")).closest("tr")!;
    expect(within(row).getByText("Runtimes near end of life")).toBeInTheDocument();
    expect(mockChannels().find((c) => c.name === "on-call")).toMatchObject({ channel_label: "#on-call", events: ["runtime.eol_soon"], enabled: true });
  });

  it("edits a channel without sending the webhook URL when left empty", async () => {
    const bodies: Record<string, unknown>[] = [];
    server.use(
      http.patch("*/api/v1/notification-channels/:id", async ({ request }) => {
        bodies.push((await request.clone().json()) as Record<string, unknown>);
        return undefined; // fall through to the mock
      }),
    );
    const { user } = await open();
    const before = mockChannels().find((c) => c.name === "weekly-digest")!.webhook_fingerprint;
    await user.click(screen.getByRole("button", { name: "Edit weekly-digest" }));
    const dialog = await screen.findByRole("dialog");
    const url = within(dialog).getByLabelText("Webhook URL");
    expect(url).toHaveValue("");
    expect(within(dialog).getByText(/Leave empty to keep the current URL/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Scan summary")).toBeChecked();

    await user.click(within(dialog).getByRole("switch", { name: "Enabled" }));
    await user.click(within(dialog).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    expect(bodies).toHaveLength(1);
    expect(bodies[0]).not.toHaveProperty("webhook_url");
    expect(bodies[0]).toMatchObject({ name: "weekly-digest", type: "slack-webhook", events: ["scan.summary"], enabled: true });
    expect(mockChannels().find((c) => c.name === "weekly-digest")!.webhook_fingerprint).toBe(before);
  });

  it("deletes a channel after confirmation", async () => {
    const { user, table } = await open();
    await user.click(screen.getByRole("button", { name: "Delete security-alerts" }));
    const confirm = await screen.findByRole("alertdialog");
    await user.click(within(confirm).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(within(table).queryByText("security-alerts")).not.toBeInTheDocument());
    expect(mockChannels().map((c) => c.name)).toEqual(["weekly-digest"]);
  });

  it("sends a test message and reports Slack errors", async () => {
    mockChannels().push({ ...mockChannels()[0]!, id: 99, name: "broken-hook" });
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: "Send a test message to security-alerts" }));
    expect(await screen.findByText("Test message sent to security-alerts")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Send a test message to broken-hook" }));
    expect(await screen.findByText(/broken-hook: Bad Gateway/)).toBeInTheDocument();
  });

  it("disables adding and editing without a master key, but still allows deleting", async () => {
    mockConfig.secretsEnabled = false;
    await open();
    expect(await screen.findByText(/HEIMDALL_MASTER_KEY/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Add Slack channel/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Edit security-alerts" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Delete security-alerts" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Send a test message to security-alerts" })).toBeEnabled();
  });
});

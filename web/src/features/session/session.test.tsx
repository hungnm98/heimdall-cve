import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { db, MOCK_PASSWORD } from "@/mocks/db";
import { ACTOR } from "@/mocks/fixtures";
import { renderApp } from "@/test/render";

describe("login", () => {
  it("asks to sign in when logged out, then shows the app", async () => {
    db.session = { auth_enabled: true, username: null };
    const user = userEvent.setup();
    renderApp("/repos");
    await user.type(await screen.findByLabelText("Username"), ACTOR);
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: /Sign in/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Wrong username or password");

    await user.clear(screen.getByLabelText("Password"));
    await user.type(screen.getByLabelText("Password"), MOCK_PASSWORD);
    await user.click(screen.getByRole("button", { name: /Sign in/ }));
    expect(await screen.findByRole("table", { name: "Repositories" })).toBeInTheDocument();
  });

  it("signs out back to the login page", async () => {
    const user = userEvent.setup();
    renderApp("/");
    await user.click(await screen.findByRole("button", { name: /Sign out/ }));
    expect(await screen.findByRole("heading", { name: "Sign in to Heimdall" })).toBeInTheDocument();
  });

  it("shows the login page when the session expires", async () => {
    const user = userEvent.setup();
    renderApp("/settings?tab=mcp-tokens");
    await screen.findByRole("table", { name: "MCP tokens" });
    db.session = { auth_enabled: true, username: null }; // expired on the server
    await user.click(screen.getByRole("tab", { name: "Sources" }));
    expect(await screen.findByRole("heading", { name: "Sign in to Heimdall" })).toBeInTheDocument();
  });

  it("has no sign out without the built-in login", async () => {
    db.session = { auth_enabled: false, username: null };
    renderApp("/");
    await screen.findAllByRole("button", { name: /Scan all/ });
    expect(screen.queryByRole("button", { name: /Sign out/ })).not.toBeInTheDocument();
  });
});

describe("MCP tokens", () => {
  it("creates a token and shows it once", async () => {
    const user = userEvent.setup();
    renderApp("/settings?tab=mcp-tokens");
    await screen.findByRole("table", { name: "MCP tokens" });

    const form = screen.getByRole("form", { name: "Create an MCP token" });
    await user.type(within(form).getByLabelText("Name"), "claude-code-alice");
    await user.click(within(form).getByRole("button", { name: /Create token/ }));
    expect(await within(form).findByText("a token with this name exists")).toBeInTheDocument();

    await user.clear(within(form).getByLabelText("Name"));
    await user.type(within(form).getByLabelText("Name"), "bob-laptop");
    await user.selectOptions(within(form).getByLabelText("Expires after"), "90");
    await user.click(within(form).getByRole("button", { name: /Create token/ }));
    const shown = await screen.findByRole("status");
    expect(shown).toHaveTextContent(/bob-laptop created/);
    expect(shown).toHaveTextContent(/hmcp_/);
    await waitFor(() => expect(within(screen.getByRole("table", { name: "MCP tokens" })).getByText("bob-laptop")).toBeInTheDocument());
    await user.click(within(shown).getByRole("button", { name: "Done" }));
    expect(screen.queryByText(/created\. Copy it now/)).not.toBeInTheDocument();
  });

  it("revokes a token (kept, status revoked) and deletes one for good", async () => {
    const user = userEvent.setup();
    renderApp("/settings?tab=mcp-tokens");
    const table = await screen.findByRole("table", { name: "MCP tokens" });
    const row = (name: string) => within(table).getByText(name).closest("tr")!;
    expect(within(row("ci-triage")).getByText("Expired")).toBeInTheDocument();
    expect(within(row("old-laptop")).queryByRole("button", { name: /Revoke/ })).not.toBeInTheDocument();

    await user.click(within(row("claude-code-alice")).getByRole("button", { name: "Revoke claude-code-alice" }));
    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(within(row("claude-code-alice")).getByText("Revoked")).toBeInTheDocument());
    expect(db.tokens.find((t) => t.name === "claude-code-alice")?.status).toBe("revoked");

    await user.click(within(row("ci-triage")).getByRole("button", { name: "Delete ci-triage" }));
    await user.click(await screen.findByRole("button", { name: "Delete" }));
    await waitFor(() => expect(within(table).queryByText("ci-triage")).not.toBeInTheDocument());
    expect(db.tokens.map((t) => t.name)).not.toContain("ci-triage");
  });
});

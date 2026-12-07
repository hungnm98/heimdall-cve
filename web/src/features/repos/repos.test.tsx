import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { db } from "@/mocks/db";
import { renderApp } from "@/test/render";

/** Repos the mock reviewed: [current review, outdated review]. */
function reviewedRepos() {
  return [...new Set(db.findings.map((f) => f.repo))].sort();
}

describe("repositories", () => {
  it("lists the repos most at risk first, with the AI verdict", async () => {
    renderApp("/repos");
    const table = await screen.findByRole("table", { name: "Repositories" });
    const rows = within(table).getAllByRole("row").slice(1);
    const records = db.repos.map((r) => db.repoRecord(r));
    const kev = (name: string) => records.find((r) => r.full_name === name)?.open_kev ?? 0;
    const firstName = within(rows[0]!).getAllByRole("link")[0]!.textContent!;
    expect(kev(firstName)).toBeGreaterThan(0);
    // No repo without KEV findings comes before one with them.
    const kevs = rows.map((r) => kev(within(r).getAllByRole("link")[0]!.textContent!));
    expect(kevs).toEqual([...kevs].sort((a, b) => b - a));
    expect(within(table).getAllByTitle(/AI agent review — unverified/).length).toBeGreaterThan(0);
  });

  it("shows the current AI review, earlier reviews and the AI triage of findings", async () => {
    const [owner, name] = reviewedRepos()[0]!.split("/");
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    expect(within(panel).getByText("Action required")).toBeInTheDocument();
    expect(within(panel).getByText(/Earlier reviews \(1\)/)).toBeInTheDocument();
    expect(within(panel).queryByRole("status")).not.toBeInTheDocument();
  });

  it("says what changed since an outdated review", async () => {
    const [owner, name] = reviewedRepos()[1]!.split("/");
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    await waitFor(() => expect(within(panel).getByRole("status")).toHaveTextContent(/1 new finding/));
    expect(within(panel).getByRole("link", { name: /Code diff/ })).toHaveAttribute("href", expect.stringContaining("/compare/"));
  });

  it("shows the AI triage column on a repo with assessed findings", async () => {
    const repo = db.findings.find((f) => f.in_kev)!.repo;
    const [owner, name] = repo.split("/");
    const user = userEvent.setup();
    const { container } = renderApp(`/repos/${owner}/${name}`);
    await user.click(await screen.findByRole("tab", { name: /Findings/ }));
    await waitFor(() => expect(screen.getByRole("columnheader", { name: "AI triage" })).toBeInTheDocument());
    expect(within(container).getAllByText("Fix now").length).toBeGreaterThan(0);
  });
});

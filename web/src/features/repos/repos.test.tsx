import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { Markdown } from "@/components/markdown";
import { db } from "@/mocks/db";
import { server } from "@/mocks/node";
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

  it("sorts by the AI review score, highest first and unreviewed repos last", async () => {
    const user = userEvent.setup();
    renderApp("/repos");
    const table = await screen.findByRole("table", { name: "Repositories" });
    await user.click(within(table).getByRole("button", { name: /AI review/ }));
    const records = db.repos.map((r) => db.repoRecord(r));
    const score = (name: string) => records.find((r) => r.full_name === name)?.review?.score ?? -1;
    // The table is rendered again for the new order: query it afresh.
    await waitFor(() => {
      const sorted = screen.getByRole("table", { name: "Repositories" });
      expect(within(sorted).getByRole("columnheader", { name: /AI review/ })).toHaveAttribute("aria-sort", "descending");
      const rows = within(sorted).getAllByRole("row").slice(1);
      const scores = rows.map((r) => score(within(r).getAllByRole("link")[0]!.textContent!));
      expect(scores[0]).toBe(Math.max(...records.map((r) => r.review?.score ?? -1)));
      expect(scores).toEqual([...scores].sort((a, b) => b - a));
    });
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
    expect(within(panel).getByRole("status")).toHaveTextContent(/code changed/);
    expect(within(panel).getByText(/Code: diff since/)).toBeInTheDocument();
    expect(within(panel).getByText("No code issues found")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: /Create GitHub issue/ })).toBeInTheDocument();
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

  it("renders the review summary as Markdown with readable evidence links", async () => {
    const [owner, name] = reviewedRepos()[0]!.split("/");
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    await waitFor(() => expect(panel.querySelector("strong")).not.toBeNull());
    expect(panel.querySelector("ol li")).not.toBeNull();
    const evidence = within(panel).getByRole("link", { name: /www\.cisa\.gov\/known-exploited/ });
    expect(evidence).toHaveTextContent("…");
    expect(evidence.closest("li")).toHaveAttribute("title", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog");
  });

  it("lists the code issues with links to the file and the CWE", async () => {
    const [owner, name] = reviewedRepos()[0]!.split("/");
    const head = db.repos.find((r) => r.full_name === `${owner}/${name}`)!.last_head_sha!;
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    const list = await within(panel).findByRole("list", { name: "Code issues" });
    expect(within(panel).getByText(/Code: full repo at/)).toBeInTheDocument();
    expect(within(list).getByRole("link", { name: /internal\/store\/users\.go:142/ })).toHaveAttribute(
      "href",
      `https://github.com/${owner}/${name}/blob/${head}/internal/store/users.go#L142`,
    );
    // line 0 = the whole file: no anchor.
    expect(within(list).getByRole("link", { name: /config\/webhooks\.yml/ })).toHaveAttribute(
      "href",
      `https://github.com/${owner}/${name}/blob/${head}/config/webhooks.yml`,
    );
    expect(within(list).getByRole("link", { name: /CWE-89/ })).toHaveAttribute("href", "https://cwe.mitre.org/data/definitions/89.html");
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(items[0]).toHaveTextContent("New");
    expect(items[1]).toHaveTextContent("Still open");
    expect(items[2]).toHaveTextContent("Resolved");
    expect(items[2]).toHaveClass("opacity-60");
    // detail and fix are Markdown too.
    expect(items[0]!.querySelector("pre code")).not.toBeNull();
  });

  it("posts the review to the GitHub issue after confirmation", async () => {
    const [owner, name] = reviewedRepos()[0]!.split("/");
    const user = userEvent.setup();
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    await user.click(await within(panel).findByRole("button", { name: /Post to GitHub issue #42/ }));
    const dialog = await screen.findByRole("alertdialog", { name: "Post this review to GitHub?" });
    expect(dialog).toHaveTextContent("Everyone with access to the repository will see it.");
    await user.click(within(dialog).getByRole("button", { name: /Post to GitHub issue #42/ }));
    expect(await screen.findByText("Posted to GitHub issue #42")).toBeInTheDocument();
    const link = await within(panel).findByRole("link", { name: /GitHub issue #42/ });
    expect(link).toHaveAttribute("href", `https://github.com/${owner}/${name}/issues/42`);
    expect(within(panel).queryByRole("button", { name: /GitHub issue/ })).not.toBeInTheDocument();
  });

  it("shows a refused publish as an error toast", async () => {
    server.use(
      http.post("*/api/v1/repos/:owner/:name/review/issue", () =>
        HttpResponse.json(
          { title: "Conflict", status: 409, detail: "The latest review is already on the issue" },
          { status: 409, headers: { "Content-Type": "application/problem+json" } },
        ),
      ),
    );
    const [owner, name] = reviewedRepos()[0]!.split("/");
    const user = userEvent.setup();
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    await user.click(await within(panel).findByRole("button", { name: /Post to GitHub issue #42/ }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: /Post to GitHub issue/ }));
    expect(await screen.findByText(/already on the issue/)).toBeInTheDocument();
  });

  it("hints how to enable publishing when GitHub issues are not configured", async () => {
    const [owner, name] = reviewedRepos()[0]!.split("/");
    server.use(
      http.get("*/api/v1/repos/:owner/:name/review", () =>
        HttpResponse.json({ ...db.getRepoReview(owner!, name!), issues_enabled: false, issue: undefined }),
      ),
    );
    renderApp(`/repos/${owner}/${name}`);
    const panel = await screen.findByRole("region", { name: /AI security review/ });
    expect(await within(panel).findByText(/Set issues\.auth/)).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: /GitHub issue/ })).not.toBeInTheDocument();
  });
});

describe("Markdown", () => {
  it("renders Markdown but never raw HTML or script URLs", () => {
    const { container } = render(
      <Markdown>
        {"**bold** and `code`\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(1)> [bad](javascript:alert(1)) [good](https://example.com)"}
      </Markdown>,
    );
    expect(container.querySelector("strong")).toHaveTextContent("bold");
    expect(container.querySelector("code")).toHaveTextContent("code");
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container).toHaveTextContent("<script>alert(1)</script>");
    expect(screen.getByText("bad").getAttribute("href") ?? "").not.toMatch(/javascript/i);
    const good = screen.getByRole("link", { name: "good" });
    expect(good).toHaveAttribute("href", "https://example.com");
    expect(good).toHaveAttribute("target", "_blank");
    expect(good).toHaveAttribute("rel", "noreferrer noopener");
  });
});

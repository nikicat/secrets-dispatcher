import { expect, test } from "@playwright/test";
import {
  historyEntry,
  pendingRequest,
  startTestBackend,
  secretKind,
  type TestBackend,
  testCommit,
} from "./fixtures/test-utils.mts";
import type { HistoryEntry } from "../src/lib/types.ts";

// These tests verify the history feature of the WebUI.

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Request History API", () => {
  test("log API endpoint returns empty array initially", async () => {
    const res = await backend.api(`/api/v1/log`);

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.entries).toEqual([]);
  });

  test("log API endpoint requires authentication", async ({ request }) => {
    const response = await request.get(`${backend.url}/api/v1/log`);
    expect(response.status()).toBe(401);
  });

  test("a resolved request is in the log", async () => {
    // Its own backend, so the log of the shared one stays empty.
    const own = await startTestBackend();
    try {
      const id = await own.createGPGSignRequest(testCommit());
      await own.resolve(id, "deny");

      const res = await own.api("/api/v1/log");
      expect(res.status).toBe(200);
      const { entries } = (await res.json()) as { entries: HistoryEntry[] };
      const entry = entries.find((e) => e.request.id === id);
      expect(entry?.resolution).toBe("denied");
      expect(entry?.request.type).toBe("gpg_sign");
    } finally {
      await own.cleanup();
    }
  });
});

test.describe("Request History UI", () => {
  test("history section is not shown when empty", async ({ page }) => {
    await backend.authenticate(page);

    // In API-only mode with no resolved requests, history section should not appear
    await expect(page.locator(".history-section")).not.toBeVisible();
  });

  test("history entry with ignored resolution shows correct badge", async ({
    page,
  }) => {
    const resolvedAt = new Date().toISOString();

    // Intercept WebSocket and inject a history_entry after snapshot
    await backend.openWith(page, {
      after: [
        {
          type: "history_entry",
          history_entry: {
            request: pendingRequest({
              id: "ignored-test-1",
              ...secretKind("write", {
                path: "/org/freedesktop/secrets/collection/default/1",
                label: "Chrome Safe Storage",
                attributes: {
                  "xdg:schema": "_chrome_dummy_schema_for_unlocking",
                },
              }),
              summary: "Chrome Safe Storage",
              requester: { invoker: { name: "chrome.service", pid: 12345 } },
            }),
            resolution: "ignored",
            resolved_at: resolvedAt,
          },
        },
      ],
    });

    // History section should appear
    await expect(page.getByText("Recent Activity")).toBeVisible();

    // Badge should show "ignored" text with the correct CSS class
    const badge = page.locator(".resolution-ignored");
    await expect(badge).toBeVisible();
    await expect(badge).toHaveText("ignored");
  });

  test("history entry with ignored resolution appears in snapshot", async ({
    page,
  }) => {
    const resolvedAt = new Date().toISOString();

    // Inject history into the snapshot itself
    await backend.openWithHistory(page, [
      {
        request: pendingRequest({
          id: "snap-ignored-1",
          ...secretKind("write", {
            path: "/org/freedesktop/secrets/collection/default/2",
            label: "Chrome Dummy",
            attributes: {
              "xdg:schema": "_chrome_dummy_schema_for_unlocking",
            },
          }),
          summary: "Chrome Dummy",
          requester: {
            sender: ":1.200",
            invoker: { name: "chrome.service", pid: 54321 },
          },
        }),
        resolution: "ignored",
        resolved_at: resolvedAt,
      },
    ]);

    // Badge should have the correct CSS class
    const badge = page.locator(".resolution-ignored");
    await expect(badge).toBeVisible();
    await expect(badge).toHaveText("ignored");

    // The item label should be visible
    await expect(page.locator(".history-items")).toHaveText("Chrome Dummy");
  });
});

test.describe("Auto-Approved History Collapsing", () => {
  test("consecutive auto-approved entries are collapsed with count", async ({
    page,
  }) => {
    await backend.openWithHistory(page, [
      historyEntry("auto_approved", {
        id: "aa-1",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
      historyEntry("auto_approved", {
        id: "aa-2",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
      historyEntry("auto_approved", {
        id: "aa-3",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
    ]);

    await expect(page.getByText("Recent Activity (3)")).toBeVisible();
    // Only 1 card rendered
    await expect(page.locator(".history-entry")).toHaveCount(1);
    // Count badge shows x3
    await expect(page.locator(".history-count")).toHaveText("×3");
  });

  test("different invokers are not collapsed", async ({ page }) => {
    await backend.openWithHistory(page, [
      historyEntry("auto_approved", {
        id: "aa-1",
        requester: { invoker: { name: "app-a.service", pid: 1000 } },
      }),
      historyEntry("auto_approved", {
        id: "aa-2",
        requester: { invoker: { name: "app-b.service", pid: 1000 } },
      }),
    ]);

    await expect(page.getByText("Recent Activity (2)")).toBeVisible();
    await expect(page.locator(".history-entry")).toHaveCount(2);
    await expect(page.locator(".history-count")).toHaveCount(0);
  });

  test("non-consecutive auto-approved entries are still collapsed", async ({
    page,
  }) => {
    await backend.openWithHistory(page, [
      historyEntry("auto_approved", {
        id: "aa-1",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
      historyEntry("approved", {
        id: "manual-1",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
      historyEntry("auto_approved", {
        id: "aa-2",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
    ]);

    await expect(page.getByText("Recent Activity (3)")).toBeVisible();
    // 2 cards: collapsed auto-approved (x2) + manual approved
    await expect(page.locator(".history-entry")).toHaveCount(2);
    await expect(page.locator(".history-count")).toHaveText("×2");
  });

  test("new auto-approved entry via WebSocket increments existing group", async ({
    page,
  }) => {
    const sendToPage = await backend.openWithHistory(page, [
      historyEntry("auto_approved", {
        id: "aa-1",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
    ]);
    sendToPage({
      type: "history_entry",
      history_entry: historyEntry("auto_approved", {
        id: "aa-2",
        requester: { invoker: { name: "app.service", pid: 1000 } },
      }),
    });

    // Wait for the second entry to arrive and group
    await expect(page.locator(".history-count")).toBeVisible();
    await expect(page.locator(".history-entry")).toHaveCount(1);
    await expect(page.locator(".history-count")).toHaveText("×2");
  });
});

// A refused HTTP request shows the operation and the rule to declare for it,
// in the history and in focus mode (ADR 0019).
test("a refused HTTP request shows what to declare", async ({ page }) => {
  await backend.openWithHistory(page, [
    historyEntry("refused", {
      id: "refused-1",
      type: "http_request",
      data: {
        operation: "",
        method: "GET",
        url: "https://api.github.com/user",
        draft: {
          api: "github",
          operation: "- name: TODO\n  request:\n    host: api.github.com\n",
          rule: "- action: approve\n  client: remote:laptop\n",
        },
      },
      summary: "GET https://api.github.com/user",
    }),
  ]);

  await expect(page.locator(".history-resolution")).toHaveText("refused");
  await page.getByText("Details", { exact: true }).click();
  await expect(page.getByText("Declare the operation")).toBeVisible();
  await expect(page.getByText("Under serve.http_apis")).toContainText("github");
  const yaml = page.locator(".draft-yaml");
  await expect(yaml.nth(0)).toContainText("host: api.github.com");
  await expect(yaml.nth(1)).toContainText("client: remote:laptop");

  // The link that a notification opens shows the request alone.
  await page.goto(`${backend.url}/?request=refused-1`);
  await expect(page.getByText("Declare the operation")).toBeVisible();
});

// A history item opens to the request's whole payload, the rule that settled
// it, and when it ended.
test("a history item opens to its details", async ({ page }) => {
  await backend.openWithHistory(page, [
    {
      ...historyEntry("denied", {
        id: "denied-1",
        type: "http_request",
        data: {
          operation: "github.issues.comment",
          method: "POST",
          url: "https://api.github.com/repos/alice/x/issues/1/comments",
        },
      }),
      rule: "deny-comments",
    },
  ]);

  const details = page.locator(".history-details");
  await expect(details.getByText("deny-comments")).not.toBeVisible();
  await details.getByText("Details", { exact: true }).click();
  await expect(details.getByText("deny-comments")).toBeVisible();
  await expect(details.getByRole("row", { name: /^resolved / })).toBeVisible();
  await expect(
    details.getByText(
      "POST https://api.github.com/repos/alice/x/issues/1/comments",
    ),
  ).toBeVisible();
});

// A history item's details stay open while the page changes around it.
test.describe("open details survive updates", () => {
  test("a request that arrives", async ({ page }) => {
    const sendToPage = await backend.openWithHistory(page, [
      historyEntry("denied", { id: "denied-1" }),
    ]);
    const details = page.locator(".history-details");
    await details.getByText("Details", { exact: true }).click();

    sendToPage({
      type: "request_created",
      request: pendingRequest({ id: "pending-1" }),
    });

    await expect(page.getByText("Pending Requests (1)")).toBeVisible();
    await expect(details).toHaveAttribute("open");
  });

  test("an entry that joins its group", async ({ page }) => {
    const entry = (id: string) =>
      historyEntry("auto_approved", {
        id,
        requester: { invoker: { name: "app.service", pid: 1000 } },
      });
    const sendToPage = await backend.openWithHistory(page, [entry("aa-1")]);
    const details = page.locator(".history-details");
    await details.getByText("Details", { exact: true }).click();

    sendToPage({ type: "history_entry", history_entry: entry("aa-2") });

    await expect(page.locator(".history-count")).toHaveText("×2");
    await expect(details).toHaveAttribute("open");
  });
});

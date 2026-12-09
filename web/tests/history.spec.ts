import { expect, test, type Page } from "@playwright/test";
import {
  historyEntry,
  pendingRequest,
  startTestBackend,
  secretKind,
  type TestBackend,
  testCommit,
} from "./fixtures/test-utils.mts";
import type {
  Decider,
  HistoryEntry,
  RequestID,
  Resolution,
} from "../src/lib/types.ts";

let backend: TestBackend;

const appService = { invoker: { name: "app.service", pid: 1000 } };

const appReads: Decider = {
  kind: "rule",
  rule: "app-reads",
  label: "rule app-reads",
};

const appByRule = (resolution: Resolution, id: RequestID) =>
  historyEntry(resolution, { id, requester: appService }, appReads);

const appRuleApproved = (id: RequestID) => appByRule("approved", id);

// Opens the only history item's details and returns them.
async function openDetails(page: Page) {
  const details = page.locator(".history-details");
  await details.getByText("Details", { exact: true }).click();
  return details;
}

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

    await expect(page.locator(".history-section")).not.toBeVisible();
  });

  test("history entry with ignored resolution shows correct badge", async ({
    page,
  }) => {
    await backend.openWith(page, {
      after: [
        {
          type: "history_entry",
          history_entry: historyEntry("ignored", {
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
        },
      ],
    });

    await expect(page.getByText("Recent Activity")).toBeVisible();

    const badge = page.locator(".resolution-ignored");
    await expect(badge).toBeVisible();
    await expect(badge).toHaveText("ignored");
  });

  test("history entry with ignored resolution appears in snapshot", async ({
    page,
  }) => {
    await backend.openWithHistory(page, [
      historyEntry("ignored", {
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
    ]);

    const badge = page.locator(".resolution-ignored");
    await expect(badge).toBeVisible();
    await expect(badge).toHaveText("ignored");

    await expect(page.locator(".history-items")).toHaveText("Chrome Dummy");
  });
});

test.describe("Grouping of entries settled at once", () => {
  test("consecutive entries approved by a rule are collapsed with count", async ({
    page,
  }) => {
    await backend.openWithHistory(page, [
      appRuleApproved("aa-1"),
      appRuleApproved("aa-2"),
      appRuleApproved("aa-3"),
    ]);

    await expect(page.getByText("Recent Activity (3)")).toBeVisible();
    await expect(page.locator(".history-entry")).toHaveCount(1);
    await expect(page.locator(".history-count")).toHaveText("×3");
  });

  test("different invokers are not collapsed", async ({ page }) => {
    await backend.openWithHistory(page, [
      historyEntry(
        "approved",
        {
          id: "aa-1",
          requester: { invoker: { name: "app-a.service", pid: 1000 } },
        },
        appReads,
      ),
      historyEntry(
        "approved",
        {
          id: "aa-2",
          requester: { invoker: { name: "app-b.service", pid: 1000 } },
        },
        appReads,
      ),
    ]);

    await expect(page.getByText("Recent Activity (2)")).toBeVisible();
    await expect(page.locator(".history-entry")).toHaveCount(2);
    await expect(page.locator(".history-count")).toHaveCount(0);
  });

  test("a rule's denial and its approval are not collapsed", async ({
    page,
  }) => {
    await backend.openWithHistory(page, [
      appRuleApproved("aa-1"),
      appByRule("denied", "rd-1"),
      appByRule("denied", "rd-2"),
    ]);

    await expect(page.locator(".history-entry")).toHaveCount(2);
    await expect(page.locator(".history-resolution")).toHaveText([
      "approved",
      "denied",
    ]);
    await expect(page.locator(".history-count")).toHaveText("×2");
  });

  test("non-consecutive entries approved by a rule are still collapsed", async ({
    page,
  }) => {
    await backend.openWithHistory(page, [
      appRuleApproved("aa-1"),
      historyEntry("approved", { id: "manual-1", requester: appService }),
      appRuleApproved("aa-2"),
    ]);

    await expect(page.getByText("Recent Activity (3)")).toBeVisible();
    // 2 cards: the two approved by a rule (x2) + the manual approval
    await expect(page.locator(".history-entry")).toHaveCount(2);
    await expect(page.locator(".history-count")).toHaveText("×2");
  });

  test("new entry approved by a rule via WebSocket increments existing group", async ({
    page,
  }) => {
    const sendToPage = await backend.openWithHistory(page, [
      appRuleApproved("aa-1"),
    ]);
    sendToPage({
      type: "history_entry",
      history_entry: appRuleApproved("aa-2"),
    });

    await expect(page.locator(".history-count")).toBeVisible();
    await expect(page.locator(".history-entry")).toHaveCount(1);
    await expect(page.locator(".history-count")).toHaveText("×2");
  });
});

test("the badge names the decider beside the resolution", async ({ page }) => {
  await backend.openWithHistory(page, [
    historyEntry(
      "approved",
      { id: "by-web" },
      { kind: "user", surface: "web", label: "via web" },
    ),
    historyEntry(
      "denied",
      { id: "by-cli" },
      { kind: "user", surface: "cli", label: "via cli" },
    ),
    historyEntry(
      "approved",
      { id: "by-rule" },
      { kind: "rule", rule: "gh-reads", label: "rule gh-reads" },
    ),
    historyEntry("expired", { id: "by-expiry" }),
  ]);

  await expect(page.locator(".history-decider")).toHaveText([
    "via web",
    "via cli",
    "rule gh-reads",
    "expiry",
  ]);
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
  await openDetails(page);
  await expect(page.getByText("Declare the operation")).toBeVisible();
  await expect(page.getByText("Under serve.http_apis")).toContainText("github");
  const yaml = page.locator(".draft-yaml");
  await expect(yaml.nth(0)).toContainText("host: api.github.com");
  await expect(yaml.nth(1)).toContainText("client: remote:laptop");

  // The link that a notification opens shows the request alone.
  await page.goto(`${backend.url}/?request=refused-1`);
  await expect(page.getByText("Declare the operation")).toBeVisible();
});

// A history item opens to the request's whole payload and when it ended.
test("a history item opens to its details", async ({ page }) => {
  await backend.openWithHistory(page, [
    historyEntry(
      "denied",
      {
        id: "denied-1",
        type: "http_request",
        data: {
          operation: "github.issues.comment",
          method: "POST",
          url: "https://api.github.com/repos/alice/x/issues/1/comments",
        },
      },
      { kind: "rule", rule: "deny-comments", label: "rule deny-comments" },
    ),
  ]);

  const details = await openDetails(page);
  await expect(details.getByRole("row", { name: /^resolved / })).toBeVisible();
  await expect(
    details.getByText(
      "POST https://api.github.com/repos/alice/x/issues/1/comments",
    ),
  ).toBeVisible();
});

test.describe("open details survive updates", () => {
  test("a request that arrives", async ({ page }) => {
    const sendToPage = await backend.openWithHistory(page, [
      historyEntry("denied", { id: "denied-1" }),
    ]);
    const details = await openDetails(page);

    sendToPage({
      type: "request_created",
      request: pendingRequest({ id: "pending-1" }),
    });

    await expect(page.getByText("Pending Requests (1)")).toBeVisible();
    await expect(details).toHaveAttribute("open");
  });

  test("an entry that joins its group", async ({ page }) => {
    const sendToPage = await backend.openWithHistory(page, [
      appRuleApproved("aa-1"),
    ]);
    const details = await openDetails(page);

    sendToPage({
      type: "history_entry",
      history_entry: appRuleApproved("aa-2"),
    });

    await expect(page.locator(".history-count")).toHaveText("×2");
    await expect(details).toHaveAttribute("open");
  });
});

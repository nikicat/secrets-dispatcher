import { expect, type Locator, test } from "@playwright/test";
import {
  autoApproveRule,
  choicesWithAutoApprove,
  choicesWithoutAutoApprove,
  expiresIn,
  historyEntry,
  historyRow,
  pendingRequest,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type {
  AutoApproveScope,
  HistoryEntry,
  PendingRequest,
  WSSnapshotMessage,
} from "../src/lib/types.ts";

let backend: TestBackend;

// Resolves once the rule timer shows a countdown and then a different one.
async function expectTicks(timer: Locator): Promise<void> {
  await expect(timer).toHaveText(/^\d+m \d+s$/);
  const before = (await timer.textContent()) ?? "";
  await expect(timer).not.toHaveText(before);
  await expect(timer).toHaveText(/^\d+m \d+s$/);
}

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Auto-Approve Rules API", () => {
  test("auto-approve list returns empty array initially", async () => {
    const res = await backend.api(`/api/v1/auto-approve`);

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data).toEqual([]);
  });

  test("auto-approve list requires authentication", async ({ request }) => {
    const response = await request.get(`${backend.url}/api/v1/auto-approve`);
    expect(response.status()).toBe(401);
  });
});

test.describe("Auto-Approve Rules WebSocket", () => {
  test("snapshot includes auto_approve_rules field", async ({ page }) => {
    let snapshotMsg: WSSnapshotMessage | null = null;

    await backend.openWith(page, {
      rewrite: (s) => {
        snapshotMsg = s;
        return s;
      },
    });
    await expect(page.getByText("No pending requests")).toBeVisible();

    expect(snapshotMsg).not.toBeNull();
    expect(snapshotMsg).toHaveProperty("auto_approve_rules");
    expect(Array.isArray(snapshotMsg!.auto_approve_rules)).toBe(true);
  });

  test("rules from snapshot appear in sidebar", async ({ page }) => {
    const expiresAt = expiresIn(90_000);

    // Intercept real server snapshot and inject rules into it
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        auto_approve_rules: [
          autoApproveRule({
            id: "test-rule-1",
            invoker_name: "test-invoker",
            expires_at: expiresAt,
          }),
        ],
      }),
    });

    await expect(page.getByText("Auto-Approve Rules")).toBeVisible();
    await expect(page.getByText("test-invoker")).toBeVisible();
    await expect(page.getByText("Secret", { exact: true })).toBeVisible();
    await expect(page.getByText("default")).toBeVisible();
  });

  test("rule_added message via WS adds rule to sidebar", async ({ page }) => {
    const expiresAt = expiresIn(90_000);

    // Forward real WS but inject a rule_added message after snapshot
    await backend.openWith(page, {
      after: [
        {
          type: "auto_approve_rule_added",
          auto_approve_rule: autoApproveRule({
            id: "ws-rule-1",
            invoker_name: "ws-invoker",
            request_type: "search",
            data: { attributes: { service: "login" } },
            expires_at: expiresAt,
          }),
        },
      ],
    });

    await expect(page.getByText("Auto-Approve Rules")).toBeVisible();
    await expect(page.getByText("ws-invoker")).toBeVisible();
    await expect(page.getByText("Search")).toBeVisible();
    await expect(page.getByText("login")).toBeVisible();
  });

  test("rule_removed message via WS removes rule from sidebar", async ({
    page,
  }) => {
    const expiresAt = expiresIn(120_000);

    const sendToPage = await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        auto_approve_rules: [
          autoApproveRule({
            id: "rule-to-remove",
            invoker_name: "remove-me",
            request_type: "search",
            data: { attributes: { service: "login" } },
            expires_at: expiresAt,
          }),
        ],
      }),
    });

    // Rule should be visible
    await expect(page.getByText("remove-me")).toBeVisible();

    // Send rule_removed
    sendToPage({
      type: "auto_approve_rule_removed",
      id: "rule-to-remove",
    });

    // Rule should disappear
    await expect(page.getByText("remove-me")).not.toBeVisible();
    await expect(page.getByText("Auto-Approve Rules")).not.toBeVisible();
  });
});

test.describe("Auto-Approve Rule Reset", () => {
  test("rule_added with same ID updates expiry instead of duplicating", async ({
    page,
  }) => {
    const initialExpiry = expiresIn(30_000);
    const resetExpiry = expiresIn(120_000);

    const sendToPage = await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        auto_approve_rules: [
          autoApproveRule({
            id: "reset-rule",
            invoker_name: "reset-invoker",
            expires_at: initialExpiry,
          }),
        ],
      }),
    });

    await expect(page.getByText("reset-invoker")).toBeVisible();

    // Should show ~30s remaining
    const timerEl = page.locator(".rule-expiry");
    await expect(timerEl).toHaveText(/^\d+s$/);

    // Simulate timer reset: backend sends rule_added with same ID, new expiry
    sendToPage({
      type: "auto_approve_rule_added",
      auto_approve_rule: autoApproveRule({
        id: "reset-rule",
        invoker_name: "reset-invoker",
        expires_at: resetExpiry,
      }),
    });

    // Should show ~2m remaining now (not ~30s)
    await expect(timerEl).toHaveText(/^\d+m \d+s$/, { timeout: 3000 });

    // Should still be exactly one rule, not two
    const ruleEntries = page.locator(".rule-entry");
    await expect(ruleEntries).toHaveCount(1);
  });

  test("timer continues ticking after reset", async ({ page }) => {
    const initialExpiry = expiresIn(10_000);
    const resetExpiry = expiresIn(65_000);

    const sendToPage = await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        auto_approve_rules: [
          autoApproveRule({
            id: "tick-rule",
            invoker_name: "tick-invoker",
            request_type: "search",
            data: {},
            expires_at: initialExpiry,
          }),
        ],
      }),
    });

    await expect(page.getByText("tick-invoker")).toBeVisible();

    // Reset the timer with a longer expiry
    sendToPage({
      type: "auto_approve_rule_added",
      auto_approve_rule: autoApproveRule({
        id: "tick-rule",
        invoker_name: "tick-invoker",
        request_type: "search",
        data: {},
        expires_at: resetExpiry,
      }),
    });

    const timerEl = page.locator(".rule-expiry");
    await expect(timerEl).toHaveText(/^\d+m \d+s$/, { timeout: 3000 });

    await expectTicks(timerEl);
  });
});

test.describe("Auto-Approve Rule Timer", () => {
  test("rule expiry timer ticks down", async ({ page }) => {
    const expiresAt = expiresIn(65_000);

    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        auto_approve_rules: [
          autoApproveRule({
            id: "timer-rule",
            invoker_name: "timer-test",
            data: {},
            expires_at: expiresAt,
          }),
        ],
      }),
    });

    await expect(page.getByText("timer-test")).toBeVisible();

    await expectTicks(page.locator(".rule-expiry"));
  });

  test("expired rules are cleaned up automatically", async ({ page }) => {
    const expiresAt = expiresIn(2_000);

    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        auto_approve_rules: [
          autoApproveRule({
            id: "expiring-rule",
            invoker_name: "expiring-test",
            data: {},
            expires_at: expiresAt,
          }),
        ],
      }),
    });

    await expect(page.getByText("expiring-test")).toBeVisible();

    // Wait for expiry cleanup (rule expires in ~2s, cleanup runs every 1s)
    await expect(page.getByText("expiring-test")).not.toBeVisible();
  });
});

test.describe("Approve and auto-approve", () => {
  const localAndRemote = () => [
    pendingRequest({ id: "local-req" }),
    pendingRequest({ id: "remote-req", choices: choicesWithoutAutoApprove }),
  ];

  test("is offered only on a request a rule could match", async ({ page }) => {
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        requests: localAndRemote(),
      }),
    });

    const card = (id: string) =>
      page
        .locator(".card")
        .filter({ has: page.locator(`.request-id[title="${id}"]`) });
    await expect(card("local-req").locator(".btn-approve-auto")).toBeVisible();
    const remote = card("remote-req");
    await expect(remote.locator(".btn-approve")).toBeVisible();
    await expect(remote.locator(".btn-approve-auto")).toHaveCount(0);
  });

  test("of similar requests is offered on history only for a request a rule could match", async ({
    page,
  }) => {
    const cancelled = (request: PendingRequest): HistoryEntry => ({
      request,
      resolution: "cancelled",
      resolved_at: new Date().toISOString(),
    });
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        history: localAndRemote().map(cancelled),
      }),
    });

    const entry = (id: string) => historyRow(page, id);
    await expect(entry("local-req").locator(".btn-auto-approve")).toBeVisible();
    const remote = entry("remote-req");
    await expect(remote.locator(".history-resolution")).toBeVisible();
    await expect(remote.locator(".btn-auto-approve")).toHaveCount(0);
  });

  test("of similar requests offers a timer reset when a rule has the request's scope", async ({
    page,
  }) => {
    const expiresAt = expiresIn(90_000);
    const scope = (exe: string): AutoApproveScope => ({
      invoker_exe: exe,
      request_type: "get_secret",
      data: { collection: "default" },
    });
    const cancelled = (id: string, exe: string): HistoryEntry =>
      historyEntry("cancelled", {
        id,
        choices: choicesWithAutoApprove(scope(exe)),
      });
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        history: [
          cancelled("same-exe", "/usr/bin/test"),
          cancelled("other-exe", "/usr/bin/spoofed"),
        ],
        // The rule's invoker name differs from the requests' on purpose: rules
        // match on the executable only.
        auto_approve_rules: [
          {
            id: "rule",
            invoker_name: "renamed",
            ...scope("/usr/bin/test"),
            expires_at: expiresAt,
          },
        ],
      }),
    });

    const button = (id: string) =>
      historyRow(page, id).locator(".btn-auto-approve");
    await expect(button("same-exe")).toHaveText("Reset auto-approve timer");
    await expect(button("other-exe")).toHaveText("Auto-approve similar");
  });
});

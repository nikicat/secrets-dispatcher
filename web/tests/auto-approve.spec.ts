import { expect, type Locator, test } from "@playwright/test";
import {
  autoApproveRuleOf,
  choicesWithAutoApprove,
  choicesWithoutAutoApprove,
  expiresIn,
  historyEntry,
  historyRow,
  madeRule,
  pendingRequest,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type {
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

test.describe("Rules API", () => {
  test("the rule list is empty initially", async () => {
    const res = await backend.api(`/api/v1/rules`);

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data).toEqual([]);
  });

  test("the rule list requires authentication", async ({ request }) => {
    const response = await request.get(`${backend.url}/api/v1/rules`);
    expect(response.status()).toBe(401);
  });
});

test.describe("Auto-Approve Rules WebSocket", () => {
  test("snapshot includes the made_rules field", async ({ page }) => {
    let snapshotMsg: WSSnapshotMessage | null = null;

    await backend.openWith(page, {
      rewrite: (s) => {
        snapshotMsg = s;
        return s;
      },
    });
    await expect(page.getByText("No pending requests")).toBeVisible();

    expect(snapshotMsg).not.toBeNull();
    expect(snapshotMsg).toHaveProperty("made_rules");
    expect(Array.isArray(snapshotMsg!.made_rules)).toBe(true);
  });

  test("rules from snapshot appear in sidebar", async ({ page }) => {
    const expiresAt = expiresIn(90_000);

    // Intercept real server snapshot and inject rules into it
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        made_rules: [
          madeRule("test-rule-1", autoApproveRuleOf("test-invoker"), expiresAt),
        ],
      }),
    });

    await expect(page.getByText("Auto-Approve Rules")).toBeVisible();
    await expect(page.getByText("test-invoker")).toBeVisible();
    await expect(
      page.getByText("Approve secret.read", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("default")).toBeVisible();
  });

  test("rule_added message via WS adds rule to sidebar", async ({ page }) => {
    const expiresAt = expiresIn(90_000);

    // Forward real WS but inject a rule_added message after snapshot
    await backend.openWith(page, {
      after: [
        {
          type: "rule_added",
          rule: madeRule(
            "ws-rule-1",
            {
              ...autoApproveRuleOf("ws-invoker"),
              operation: ["secret.search"],
              params: { "attributes.service": ["login"] },
            },
            expiresAt,
          ),
        },
      ],
    });

    await expect(page.getByText("Auto-Approve Rules")).toBeVisible();
    await expect(page.getByText("ws-invoker")).toBeVisible();
    await expect(page.getByText("secret.search")).toBeVisible();
    await expect(page.getByText("login")).toBeVisible();
  });

  test("rule_removed message via WS removes rule from sidebar", async ({
    page,
  }) => {
    const expiresAt = expiresIn(120_000);

    const sendToPage = await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        made_rules: [
          madeRule(
            "rule-to-remove",
            {
              ...autoApproveRuleOf("remove-me"),
              operation: ["secret.search"],
              params: { "attributes.service": ["login"] },
            },
            expiresAt,
          ),
        ],
      }),
    });

    // Rule should be visible
    await expect(page.getByText("remove-me")).toBeVisible();

    // Send rule_removed
    sendToPage({
      type: "rule_removed",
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
        made_rules: [
          madeRule(
            "reset-rule",
            autoApproveRuleOf("reset-invoker"),
            initialExpiry,
          ),
        ],
      }),
    });

    await expect(page.getByText("reset-invoker")).toBeVisible();

    // Should show ~30s remaining
    const timerEl = page.locator(".rule-expiry");
    await expect(timerEl).toHaveText(/^\d+s$/);

    // Simulate timer reset: backend sends rule_added with same ID, new expiry
    sendToPage({
      type: "rule_added",
      rule: madeRule(
        "reset-rule",
        autoApproveRuleOf("reset-invoker"),
        resetExpiry,
      ),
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
        made_rules: [
          madeRule(
            "tick-rule",
            {
              ...autoApproveRuleOf("tick-invoker"),
              operation: ["secret.search"],
              params: {},
            },
            initialExpiry,
          ),
        ],
      }),
    });

    await expect(page.getByText("tick-invoker")).toBeVisible();

    // Reset the timer with a longer expiry
    sendToPage({
      type: "rule_added",
      rule: madeRule(
        "tick-rule",
        {
          ...autoApproveRuleOf("tick-invoker"),
          operation: ["secret.search"],
          params: {},
        },
        resetExpiry,
      ),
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
        made_rules: [
          madeRule(
            "timer-rule",
            { ...autoApproveRuleOf("timer-test"), params: {} },
            expiresAt,
          ),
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
        made_rules: [
          madeRule(
            "expiring-rule",
            { ...autoApproveRuleOf("expiring-test"), params: {} },
            expiresAt,
          ),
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
      by: { kind: "ended", name: "cancelled" },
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

  test("of similar requests offers a timer reset when a rule is the request's", async ({
    page,
  }) => {
    const cancelled = (id: string, invoker: string): HistoryEntry =>
      historyEntry("cancelled", {
        id,
        choices: choicesWithAutoApprove(autoApproveRuleOf(invoker)),
      });
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        history: [
          cancelled("same-exe", "test"),
          cancelled("other-exe", "spoofed"),
        ],
        made_rules: [madeRule("rule", autoApproveRuleOf("test"))],
      }),
    });

    const button = (id: string) =>
      historyRow(page, id).locator(".btn-auto-approve");
    await expect(button("same-exe")).toHaveText("Reset auto-approve timer");
    await expect(button("other-exe")).toHaveText("Auto-approve similar");
  });
});

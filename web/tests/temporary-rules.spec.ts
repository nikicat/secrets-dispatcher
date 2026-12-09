import { expect, type Locator, type Page, test } from "@playwright/test";
import {
  addedRuleOf,
  choicesWithAddRule,
  choicesWithoutAddRule,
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
import { settings } from "../src/lib/settings.ts";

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

test.describe("Temporary Rules WebSocket", () => {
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
          madeRule("test-rule-1", addedRuleOf("test-invoker"), expiresAt),
        ],
      }),
    });

    await expect(page.getByText("Temporary Rules")).toBeVisible();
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
              ...addedRuleOf("ws-invoker"),
              operation: ["secret.search"],
              params: { "attributes.service": ["login"] },
            },
            expiresAt,
          ),
        },
      ],
    });

    await expect(page.getByText("Temporary Rules")).toBeVisible();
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
              ...addedRuleOf("remove-me"),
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
    await expect(page.getByText("Temporary Rules")).not.toBeVisible();
  });
});

test.describe("Temporary Rule Reset", () => {
  test("rule_added with same ID updates expiry instead of duplicating", async ({
    page,
  }) => {
    const initialExpiry = expiresIn(30_000);
    const resetExpiry = expiresIn(120_000);

    const sendToPage = await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        made_rules: [
          madeRule("reset-rule", addedRuleOf("reset-invoker"), initialExpiry),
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
      rule: madeRule("reset-rule", addedRuleOf("reset-invoker"), resetExpiry),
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
              ...addedRuleOf("tick-invoker"),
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
          ...addedRuleOf("tick-invoker"),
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

test.describe("Temporary Rule Timer", () => {
  test("rule expiry timer ticks down", async ({ page }) => {
    const expiresAt = expiresIn(65_000);

    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        made_rules: [
          madeRule(
            "timer-rule",
            { ...addedRuleOf("timer-test"), params: {} },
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
            { ...addedRuleOf("expiring-test"), params: {} },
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

test.describe("Rule from a request", () => {
  const localAndRemote = () => [
    pendingRequest({ id: "local-req" }),
    pendingRequest({ id: "remote-req", choices: choicesWithoutAddRule }),
  ];

  test("Approve + rule is offered only on a request a rule could match", async ({
    page,
  }) => {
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
    await expect(card("local-req").locator(".btn-approve-rule")).toBeVisible();
    const remote = card("remote-req");
    await expect(remote.locator(".btn-approve")).toBeVisible();
    await expect(remote.locator(".btn-approve-rule")).toHaveCount(0);
  });

  test("Add rule is offered on history only for a request a rule could match", async ({
    page,
  }) => {
    const cancelled = (request: PendingRequest): HistoryEntry => ({
      request,
      resolution: "cancelled",
      resolved_at: new Date().toISOString(),
      by: { kind: "ended", name: "cancelled", label: "cancelled" },
    });
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        history: localAndRemote().map(cancelled),
      }),
    });

    const entry = (id: string) => historyRow(page, id);
    await expect(entry("local-req").locator(".btn-add-rule")).toBeVisible();
    const remote = entry("remote-req");
    await expect(remote.locator(".history-resolution")).toBeVisible();
    await expect(remote.locator(".btn-add-rule")).toHaveCount(0);
  });

  test("Add rule becomes Extend rule when a rule is the request's", async ({
    page,
  }) => {
    const cancelled = (id: string, invoker: string): HistoryEntry =>
      historyEntry("cancelled", {
        id,
        choices: choicesWithAddRule(addedRuleOf(invoker)),
      });
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        history: [
          cancelled("same-exe", "test"),
          cancelled("other-exe", "spoofed"),
        ],
        made_rules: [madeRule("rule", addedRuleOf("test"))],
      }),
    });

    const button = (id: string) =>
      historyRow(page, id).locator(".btn-add-rule");
    await expect(button("same-exe")).toHaveText("Extend rule");
    await expect(button("other-exe")).toHaveText("Add rule");
  });
});

test.describe("Rule duration", () => {
  const storedDuration = (page: Page) =>
    page.evaluate((k) => localStorage.getItem(k), settings.ruleDuration.key);

  test("Approve + rule sends the chosen duration, which persists", async ({
    page,
  }) => {
    await backend.openWith(page, {
      rewrite: (s) => ({ ...s, requests: [pendingRequest({ id: "dur-req" })] }),
    });

    const card = page.locator(".card");
    const select = card.locator(".rule-duration");
    await expect(select).toHaveValue("2m");
    await select.selectOption("1h");
    await expect(card.locator(".btn-approve-rule")).toHaveAttribute(
      "title",
      "Approve, and approve similar requests for 1h",
    );

    const sent = page.waitForRequest((r) =>
      r.url().endsWith("/pending/dur-req/approve-and-add-rule"),
    );
    await card.locator(".btn-approve-rule").click();
    expect((await sent).postDataJSON()).toEqual({ duration: "1h" });
    expect(await storedDuration(page)).toBe("1h");
  });

  test("Add rule sends the chosen duration", async ({ page }) => {
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        history: [historyEntry("cancelled", { id: "dur-cancelled" })],
      }),
    });

    const row = historyRow(page, "dur-cancelled");
    await row.locator(".rule-duration").selectOption("8h");
    await expect(row.locator(".btn-add-rule")).toHaveAttribute(
      "title",
      "Approve similar requests for 8h",
    );

    const sent = page.waitForRequest(
      (r) => r.url().endsWith("/api/v1/rules") && r.method() === "POST",
    );
    await row.locator(".btn-add-rule").click();
    expect((await sent).postDataJSON()).toEqual({
      request_id: "dur-cancelled",
      duration: "8h",
    });
    expect(await storedDuration(page)).toBe("8h");
  });
});

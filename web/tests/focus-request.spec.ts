import { expect, type Page, test } from "@playwright/test";
import {
  type CommitFields,
  startTestBackend,
  type TestBackend,
  testCommit,
} from "./fixtures/test-utils.mts";

declare global {
  interface Window {
    __closeCalled: boolean;
  }
}

// These tests verify the single-request focus mode, where clicking a desktop
// notification opens the web UI showing only the targeted request.
//
// Auto-close behavior:
//   - Approved/Denied (from any channel) → window.close()
//   - Cancelled/Expired → keep page open, show "no longer pending" message

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

/** POST a GPG sign request and return the request_id. */
async function createRequest(
  overrides: Partial<CommitFields> = {},
): Promise<string> {
  return backend.createGPGSignRequest(testCommit(overrides), "focus-test");
}

/** Logs the page in to the given backend and opens the request's focus view. */
async function openFocused(
  page: Page,
  requestId: string,
  on: TestBackend = backend,
): Promise<void> {
  await on.authenticate(page);
  await page.goto(`${on.url}/?request=${requestId}`);
}

/** Records window.close() calls and keeps the window open. */
async function spyWindowClose(page: Page): Promise<void> {
  await page.evaluate(() => {
    window.__closeCalled = false;
    window.close = () => {
      window.__closeCalled = true;
    };
  });
}

function wasWindowCloseCalled(page: Page): Promise<boolean> {
  return page.evaluate(() => window.__closeCalled);
}

test.describe("Focus Mode — Basic Display", () => {
  test("shows only the focused request", async ({ page }) => {
    const reqId = await createRequest({ commit_msg: "feat: focused request" });

    await openFocused(page, reqId);

    const card = page.locator(".card");
    await expect(card).toBeVisible();
    await expect(card.locator(".item-summary")).toContainText(
      "feat: focused request",
    );
    await expect(page.locator(".card")).toHaveCount(1);

    await backend.resolve(reqId, "deny");
  });

  test("shows a link back to the dashboard", async ({ page }) => {
    const reqId = await createRequest({ commit_msg: "feat: dashboard link" });

    await openFocused(page, reqId);

    const dashboardLink = page.getByRole("link", { name: "Back to dashboard" });
    await expect(dashboardLink).toBeVisible();
    await expect(dashboardLink).toHaveAttribute("href", "/");

    await dashboardLink.click();
    await expect(page).toHaveURL(`${backend.url}/`);
    await expect(page.getByText("Pending Requests (1)")).toBeVisible();

    await backend.resolve(reqId, "deny");
  });

  test("hides sidebar and header actions", async ({ page }) => {
    const reqId = await createRequest();

    await openFocused(page, reqId);
    await expect(page.locator(".card")).toBeVisible();

    // Header title still shown
    await expect(page.locator("header h1")).toHaveText("Secrets Dispatcher");

    // Sidebar and header actions not rendered
    await expect(page.locator(".sidebar")).not.toBeAttached();
    await expect(page.locator(".header-actions")).not.toBeAttached();

    await backend.resolve(reqId, "deny");
  });

  test("does not show other pending requests", async ({ page }) => {
    const reqId1 = await createRequest({ commit_msg: "feat: request one" });
    const reqId2 = await createRequest({ commit_msg: "feat: request two" });

    await openFocused(page, reqId1);

    await expect(page.locator(".card")).toHaveCount(1);
    await expect(page.locator(".item-summary")).toContainText(
      "feat: request one",
    );
    await expect(page.locator(".item-summary")).not.toContainText(
      "feat: request two",
    );

    await backend.resolve(reqId1, "deny");
    await backend.resolve(reqId2, "deny");
  });

  test("does not show history section", async ({ page }) => {
    const reqId = await createRequest();

    await openFocused(page, reqId);
    await expect(page.locator(".card")).toBeVisible();
    await expect(page.locator(".history-section")).not.toBeVisible();

    await backend.resolve(reqId, "deny");
  });
});

test.describe("Focus Mode — Auto-close on Resolve", () => {
  test("deny in UI calls window.close()", async ({ page }) => {
    const reqId = await createRequest({ commit_msg: "feat: deny in UI" });

    await openFocused(page, reqId);
    await expect(page.locator(".card")).toBeVisible();
    await spyWindowClose(page);

    await page.getByRole("button", { name: "Deny" }).click();

    await expect.poll(() => wasWindowCloseCalled(page)).toBe(true);
  });

  test("approve in UI calls window.close()", async ({ page }) => {
    const reqId = await createRequest({
      commit_msg: "feat: approve in UI",
    });

    await openFocused(page, reqId);
    await expect(page.locator(".card")).toBeVisible();
    await spyWindowClose(page);

    await page.getByRole("button", { name: "Approve", exact: true }).click();

    await expect.poll(() => wasWindowCloseCalled(page)).toBe(true);
  });

  test("deny via external API calls window.close()", async ({ page }) => {
    const reqId = await createRequest({
      commit_msg: "feat: external deny",
    });

    await openFocused(page, reqId);
    await expect(page.locator(".card")).toBeVisible();
    await spyWindowClose(page);

    // Deny from outside (simulates another tab or notification button)
    await backend.resolve(reqId, "deny");

    await expect.poll(() => wasWindowCloseCalled(page)).toBe(true);
  });
});

test.describe("Focus Mode — Cancel/Expire Keep Open", () => {
  test("cancel shows message without closing", async ({ page }) => {
    const reqId = await createRequest({
      commit_msg: "feat: to be cancelled",
    });

    await openFocused(page, reqId);
    await expect(page.locator(".card")).toBeVisible();
    await spyWindowClose(page);

    await backend.resolve(reqId, "cancel");

    await expect(page.getByText("Request is no longer pending")).toBeVisible();
    expect(await wasWindowCloseCalled(page)).toBe(false);
  });
});

test.describe("Focus Mode — Invalid/Missing Request", () => {
  test("shows 'not found' for nonexistent request ID", async ({ page }) => {
    await openFocused(page, "nonexistent-id-12345");

    await expect(page.getByText("Request not found")).toBeVisible();
    await expect(page.locator(".card")).not.toBeAttached();
  });

  test("shows 'not found' for already-resolved request", async ({ page }) => {
    const reqId = await createRequest({ commit_msg: "feat: already resolved" });
    await backend.resolve(reqId, "deny");

    await openFocused(page, reqId);

    await expect(page.getByText("Request not found")).toBeVisible();
  });
});

test.describe("Focus Mode — Auth Integration", () => {
  test("token and request params work together", async ({ page }) => {
    const reqId = await createRequest({ commit_msg: "feat: auth + focus" });

    // Navigate with both token and request params
    const loginURL = await backend.generateLoginURL();
    await page.goto(`${loginURL}&request=${reqId}`);

    const card = page.locator(".card");
    await expect(card).toBeVisible();
    await expect(card.locator(".item-summary")).toContainText(
      "feat: auth + focus",
    );

    await backend.resolve(reqId, "deny");
  });
});

test.describe("Focus Mode — Request Expiration", () => {
  let shortBackend: TestBackend;

  test.beforeAll(async () => {
    shortBackend = await startTestBackend({ extraArgs: ["--timeout", "2s"] });
  });

  test.afterAll(async () => {
    await shortBackend.cleanup();
  });

  test("shows message when focused request expires", async ({ page }) => {
    const reqId = await shortBackend.createGPGSignRequest(
      testCommit({ commit_msg: "feat: will expire" }),
      "expire-test",
    );

    await openFocused(page, reqId, shortBackend);
    await expect(page.locator(".card")).toBeVisible();
    await spyWindowClose(page);

    // Wait for expiration (2s timeout + buffer)
    await expect(page.getByText("Request is no longer pending")).toBeVisible();

    // Should NOT auto-close on expiration
    expect(await wasWindowCloseCalled(page)).toBe(false);
  });
});

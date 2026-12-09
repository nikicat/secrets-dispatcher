import { expect, test } from "@playwright/test";
import {
  pendingRequest,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import { settings } from "../src/lib/settings.ts";

// These tests verify the timestamp display toggle feature in the WebUI.
// Users can click on timestamps to toggle between relative ("5 minutes ago")
// and absolute ("14:32:15") display formats.

// What the app's formatter shows in each format.
const RELATIVE_TIME = /just now|minute|hour|day/;
const ABSOLUTE_TIME = /\d{1,2}:\d{2}:\d{2}/;

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Timestamp Display Toggle", () => {
  test.beforeEach(async ({ page }) => {
    const uniqueId = `test-${Date.now()}-${Math.random()
      .toString(36)
      .slice(2)}`;
    const res = await backend.api("/api/v1/test/history", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        request: pendingRequest({ id: uniqueId }),
        resolution: "approved",
        resolved_at: new Date().toISOString(),
      }),
    });
    expect(res.ok).toBe(true);

    await backend.authenticate(page);
    await expect(page.locator(".history-entry").first()).toBeVisible();
  });

  test("shows relative time by default", async ({ page }) => {
    const timestamp = page.locator(".history-time").first();
    await expect(timestamp).toContainText(RELATIVE_TIME);
  });

  test("click toggles to absolute time", async ({ page }) => {
    const timestamp = page.locator(".history-time").first();

    await expect(timestamp).toContainText(RELATIVE_TIME);

    await timestamp.click();

    await expect(timestamp).toHaveText(ABSOLUTE_TIME);
  });

  test("click again toggles back to relative time", async ({ page }) => {
    const timestamp = page.locator(".history-time").first();

    await timestamp.click();
    await expect(timestamp).toHaveText(ABSOLUTE_TIME);

    await timestamp.click();
    await expect(timestamp).toContainText(RELATIVE_TIME);
  });

  test("preference persists after page reload", async ({ page }) => {
    const timestamp = page.locator(".history-time").first();

    await timestamp.click();
    await expect(timestamp).toHaveText(ABSOLUTE_TIME);

    await page.reload();
    await expect(page.locator(".history-entry").first()).toBeVisible();

    const reloadedTimestamp = page.locator(".history-time").first();
    await expect(reloadedTimestamp).toHaveText(ABSOLUTE_TIME);
  });

  test("preference stored in localStorage", async ({ page }) => {
    const stored = () =>
      page.evaluate((k) => localStorage.getItem(k), settings.timeFormat.key);
    let format = await stored();
    expect(format).toBeNull();

    await page.locator(".history-time").first().click();

    format = await stored();
    expect(format).toBe("absolute");

    await page.locator(".history-time").first().click();
    format = await stored();
    expect(format).toBe("relative");
  });
});

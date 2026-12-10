import { expect, test } from "@playwright/test";
import {
  generateJWT,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type { PendingListResponse } from "../src/lib/types.ts";

// These tests verify the approval flow of the WebUI.

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Approval Flow", () => {
  test.beforeEach(async ({ page }) => {
    await backend.authenticate(page);
  });

  test("shows empty state when no pending requests", async ({ page }) => {
    // In API-only mode, there are no pending requests
    await expect(page.getByText("No pending requests")).toBeVisible();
  });

  test("status indicator shows connected state", async ({ page }) => {
    // Verify the status indicator is visible and shows connected
    const statusIndicator = page.locator(".status-indicator");
    await expect(statusIndicator).toBeVisible();
    await expect(statusIndicator.getByText("Connected")).toBeVisible();
  });

  test("header shows correct title", async ({ page }) => {
    await expect(page.locator("header h1")).toHaveText("Secrets Dispatcher");
  });

  test("authenticated API calls succeed", async ({ request }) => {
    // Exchange JWT for session cookie
    const token = await backend.getAuthToken();
    const jwt = generateJWT(token);

    // Get session cookie
    const authResponse = await request.post(`${backend.url}/api/v1/auth`, {
      data: { token: jwt },
    });
    expect(authResponse.status()).toBe(200);

    // Now make authenticated requests using the cookie
    const statusResponse = await request.get(`${backend.url}/api/v1/status`, {
      headers: {
        Cookie:
          authResponse.headers()["set-cookie"]?.split(";")[0] ||
          `session=${token}`,
      },
    });

    expect(statusResponse.status()).toBe(200);
    const status = await statusResponse.json();
    expect(status.running).toBe(true);
    expect(status.clients).toEqual([
      {
        name: "local",
        transport: "session_bus",
      },
    ]);
    expect(status.pending_count).toBe(0);
  });

  test("pending list returns empty array in API-only mode", async () => {
    // Get auth cookie
    const res = await backend.api(`/api/v1/pending`);

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.requests).toEqual([]);
  });

  test("approve endpoint returns 404 for nonexistent request", async () => {
    const res = await backend.api(`/api/v1/pending/nonexistent-id/approve`, {
      method: "POST",
    });

    expect(res.status).toBe(404);
  });

  test("deny endpoint returns 404 for nonexistent request", async () => {
    const res = await backend.api(`/api/v1/pending/nonexistent-id/deny`, {
      method: "POST",
    });

    expect(res.status).toBe(404);
  });

  test("pending list response has the request envelope", async () => {
    const reqId = await backend.createGPGSignRequest({ repo_name: "envelope" });

    const res = await backend.api(`/api/v1/pending`);
    expect(res.status).toBe(200);
    const data = (await res.json()) as PendingListResponse;
    const req = data.requests.find((r) => r.id === reqId);
    expect(req?.action).toBe("Sign commit");
    expect(req?.target).toBe("envelope");
    expect(req?.description).toBeTruthy();

    await backend.resolve(reqId, "deny");
  });
});

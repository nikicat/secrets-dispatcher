import { expect, test } from "@playwright/test";
import { startTestBackend, type TestBackend } from "./fixtures/test-utils.mts";

// These tests verify the WebSocket functionality of the WebUI.

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("WebSocket Connection", () => {
  test("receives snapshot on connect", async ({ page }) => {
    await backend.authenticate(page);

    // Wait for WebSocket connection and snapshot
    await expect(page.getByText("No pending requests")).toBeVisible();

    // Default config has a "local" client (session_bus downstream)
    await expect(page.getByText("local")).toBeVisible();
  });

  test("status indicator reflects WebSocket connection state", async ({
    page,
  }) => {
    await backend.authenticate(page);

    // Verify connected status indicator
    const statusIndicator = page.locator(".status-indicator");
    await expect(statusIndicator).toBeVisible();

    // Check for the green dot (connected state)
    const statusDot = statusIndicator.locator(".status-dot");
    await expect(statusDot).toHaveClass(/ok/);
  });

  test("WebSocket endpoint requires authentication", async ({ request }) => {
    // Try to connect to WebSocket endpoint without auth
    // Note: Playwright's request API doesn't support WebSocket,
    // but we can verify the endpoint exists and requires auth
    const response = await request.get(`${backend.url}/api/v1/ws`);

    // Should fail with 401 (unauthorized) or other client error
    expect(response.status()).toBeGreaterThanOrEqual(400);
  });
});

test.describe("WebSocket Real-time Updates", () => {
  test("shows connected clients from snapshot", async ({ page }) => {
    await backend.authenticate(page);

    // Default config has one "local" client
    await expect(page.getByText("1 client connected")).toBeVisible();
    await expect(page.getByText("local")).toBeVisible();
  });
});

test.describe("WebSocket API Integration", () => {
  test("WebSocket and REST API return consistent data", async ({ page }) => {
    await backend.authenticate(page);

    const res = await backend.api(`/api/v1/status`);

    expect(res.status).toBe(200);
    const status = await res.json();

    // Default config has a "local" client
    expect(status.running).toBe(true);
    expect(status.clients).toEqual([
      {
        name: "local",
        socket_path: "session_bus",
      },
    ]);

    // UI shows the client
    await expect(page.getByText("local")).toBeVisible();
  });

  test("pending list is empty on a fresh backend", async () => {
    const res = await backend.api(`/api/v1/pending`);

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.requests).toEqual([]);
  });
});

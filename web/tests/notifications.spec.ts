import { expect, type Page, test } from "@playwright/test";
import {
  pendingRequest,
  secretKind,
  startTestBackend,
  storedSetting,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import { settings } from "../src/lib/settings.ts";
import type { PendingRequest } from "../src/lib/types.ts";

declare global {
  interface Window {
    __notificationCalls: Array<{
      title: string;
      options: NotificationOptions;
    }>;
  }
}

// These tests verify the browser notification functionality.
// Due to Playwright limitations (headless mode doesn't support real notifications,
// WebKit doesn't work at all), we use a spy pattern to track Notification API calls.

/** The notification permission and page visibility the spy reports. */
interface SpyState {
  permission: NotificationPermission;
  hidden: boolean;
}

const HIDDEN_GRANTED: SpyState = { permission: "granted", hidden: true };

/**
 * Makes every document the page loads see a Notification spy with the given
 * permission and visibility. notificationCalls reads what it recorded.
 */
async function installNotificationSpy(page: Page, spy: SpyState) {
  await page.addInitScript(({ permission, hidden }) => {
    window.__notificationCalls = [];

    const SpyNotification = function (
      this: Notification,
      title: string,
      options?: NotificationOptions,
    ) {
      window.__notificationCalls.push({ title, options: options ?? {} });
      return { onclick: null, close: () => {} } as unknown as Notification;
    } as unknown as typeof Notification;

    Object.defineProperty(SpyNotification, "permission", {
      get: () => permission,
      configurable: true,
    });
    SpyNotification.requestPermission = () => Promise.resolve(permission);

    Object.defineProperty(window, "Notification", {
      value: SpyNotification,
      writable: true,
      configurable: true,
    });

    if (hidden) {
      Object.defineProperty(document, "hidden", {
        get: () => true,
        configurable: true,
      });
    }
  }, spy);
}

let backend: TestBackend;

/**
 * Opens the app on `page` with the notification spy reporting `spy`, and with
 * `requests` pending. Resolves once the app shows them, by which time it has
 * decided whether to notify.
 */
async function openWithRequests(
  page: Page,
  spy: SpyState,
  requests: PendingRequest[],
) {
  await installNotificationSpy(page, spy);
  await backend.openWith(page, {
    // With no delay, the app decides on each notification as the request arrives.
    rewrite: (s) => ({ ...s, notification_delay_ms: 0 }),
    after: requests.map((request) => ({ type: "request_created", request })),
  });
  await expect(page.locator(".card-header")).toHaveCount(requests.length);
}

function notificationCalls(page: Page) {
  return page.evaluate(() => window.__notificationCalls);
}

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Browser Notifications", () => {
  test("app loads successfully with notification permission denied", async ({
    page,
  }) => {
    await installNotificationSpy(page, { permission: "denied", hidden: false });

    await backend.authenticate(page);

    // App should still work without notifications
    await expect(page.getByText("No pending requests")).toBeVisible();
  });

  test("a request that arrives while the page is hidden raises a notification", async ({
    page,
  }) => {
    await openWithRequests(page, HIDDEN_GRANTED, [
      pendingRequest({
        id: "test-123",
        ...secretKind("get_secret", {
          path: "/secrets/api-key",
          label: "API Key",
          attributes: {},
        }),
        target: "API Key",
        requester: {
          connection_pid: 1234,
          invoker: undefined,
          systemd_unit: "my-app.service",
        },
      }),
    ]);

    expect(await notificationCalls(page)).toMatchObject([
      {
        title: "Secret request",
        options: {
          body: "Read secret API Key\nFrom: my-app.service (UID 1000)",
          tag: "test-123",
          requireInteraction: true,
        },
      },
    ]);
  });

  test("no notification while the page is visible", async ({ page }) => {
    await openWithRequests(page, { permission: "granted", hidden: false }, [
      pendingRequest({ id: "test-visible" }),
    ]);

    expect(await notificationCalls(page)).toEqual([]);
  });

  test("no notification when permission is denied", async ({ page }) => {
    await openWithRequests(page, { permission: "denied", hidden: true }, [
      pendingRequest({ id: "test-denied" }),
    ]);

    expect(await notificationCalls(page)).toEqual([]);
  });

  test("notification body shows the action, the target, the description and the PID", async ({
    page,
  }) => {
    await openWithRequests(page, HIDDEN_GRANTED, [
      pendingRequest({
        id: "test-multi",
        ...secretKind(
          "get_secret",
          { path: "/secrets/key1", label: "Key 1", attributes: {} },
          { path: "/secrets/key2", label: "Key 2", attributes: {} },
          { path: "/secrets/key3", label: "Key 3", attributes: {} },
        ),
        target: "3 items",
        description: "Key 1\nKey 2\nKey 3",
        requester: { connection_pid: 5678, invoker: undefined },
      }),
    ]);

    expect(await notificationCalls(page)).toMatchObject([
      {
        options: {
          body: "Read secret 3 items\nKey 1\nKey 2\nKey 3\nFrom: UID 1000 (PID 5678)",
        },
      },
    ]);
  });

  test("notification body shows a search request's action and target", async ({
    page,
  }) => {
    await openWithRequests(page, HIDDEN_GRANTED, [
      pendingRequest({
        id: "test-search",
        type: "search",
        data: { attributes: { username: "admin" } },
        action: "Search secrets",
        target: "username=admin",
        requester: { connection_pid: 4321, invoker: undefined },
      }),
    ]);

    expect(await notificationCalls(page)).toMatchObject([
      {
        options: {
          body: "Search secrets username=admin\nFrom: UID 1000 (PID 4321)",
        },
      },
    ]);
  });

  test.describe("with notification permission granted", () => {
    test.use({ permissions: ["notifications"] });

    test("app loads successfully with notification permission granted", async ({
      page,
    }) => {
      await backend.authenticate(page);

      // App should work normally with notifications enabled
      await expect(page.getByText("No pending requests")).toBeVisible();
    });

    test("notification toggle button is visible and defaults to enabled", async ({
      page,
    }) => {
      await backend.authenticate(page);

      const toggle = page.getByRole("button", { name: "Toggle notifications" });
      await expect(toggle).toBeVisible();
      await expect(toggle).toHaveAttribute("title", "Notifications enabled");
    });

    test("notification toggle disables and persists in localStorage", async ({
      page,
    }) => {
      await backend.authenticate(page);

      const toggle = page.getByRole("button", { name: "Toggle notifications" });

      // Click to disable
      await toggle.click();
      await expect(toggle).toHaveAttribute("title", "Notifications disabled");

      // Verify localStorage was set
      const storedFlag = () =>
        storedSetting(page, settings.notificationsEnabled);
      const stored = await storedFlag();
      expect(stored).toBe("false");

      // Reload and verify it persists
      await page.reload();
      await expect(page.getByText("No pending requests")).toBeVisible();
      const toggleAfterReload = page.getByRole("button", {
        name: "Toggle notifications",
      });
      await expect(toggleAfterReload).toHaveAttribute(
        "title",
        "Notifications disabled",
      );

      // Click to re-enable
      await toggleAfterReload.click();
      await expect(toggleAfterReload).toHaveAttribute(
        "title",
        "Notifications enabled",
      );
      const storedAfter = await storedFlag();
      expect(storedAfter).toBe("true");
    });
  });
});

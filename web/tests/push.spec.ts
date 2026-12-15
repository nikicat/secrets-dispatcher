import {
  expect,
  firefox,
  test,
  type Browser,
  type Page,
} from "@playwright/test";
import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { join } from "node:path";
import {
  historyRow,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type { ClickMessage } from "../src/lib/types.ts";
import { serviceWorkerURL } from "../src/lib/service-worker.ts";

// A request reaches a backgrounded page as a Web Push through a real browser
// push client, and the notification's action answers it (ADR 0025).

const PUSHSTUB = join(import.meta.dirname, "..", "..", ".build", "pushstub");

// Only Firefox lets a test point its push client at another push service.
test.skip(({ browserName }) => browserName !== "firefox");

let stub: ChildProcess;
let stubAddress: string;
let browser: Browser;
let backend: TestBackend;

test.beforeAll(async () => {
  stub = spawn(PUSHSTUB, { stdio: ["ignore", "pipe", "inherit"] });
  const [address] = await once(
    createInterface({ input: stub.stdout! }),
    "line",
  );
  stubAddress = address as string;
  browser = await firefox.launch({
    firefoxUserPrefs: {
      "dom.push.enabled": true,
      "dom.push.connection.enabled": true,
      "dom.push.serverURL": `ws://${stubAddress}/`,
      "dom.push.testing.allowInsecureServerURL": true,
      "permissions.default.desktop-notification": 1,
    },
  });
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend?.cleanup();
  await browser?.close();
  stub?.kill();
});

// Starts the browser's push client and resolves once it has said hello to the
// stub. Firefox loses the push call that starts its push client, so this call
// is not awaited, and the page's own subscribe comes after it.
async function startPushClient(page: Page): Promise<void> {
  await page.goto(backend.url);
  await page.evaluate(async (url) => {
    const registration = await navigator.serviceWorker.register(url);
    void registration.pushManager.getSubscription();
  }, serviceWorkerURL);
  await expect
    .poll(
      async () =>
        (await (await fetch(`http://${stubAddress}/hellos`)).json()) as number,
    )
    .toBeGreaterThan(0);
}

// Returns the titles of the service worker's notifications for the request.
function notifications(page: Page, id: string): Promise<string[]> {
  return page.evaluate(async (tag) => {
    const registration = await navigator.serviceWorker.ready;
    return (await registration.getNotifications({ tag })).map((n) => n.title);
  }, id);
}

test("a pushed request shows a notification whose action answers it", async () => {
  const page = await browser.newPage();
  await startPushClient(page);
  const subscribed = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/v1/push") &&
      r.request().method() === "PUT" &&
      r.ok(),
  );
  await backend.authenticate(page);
  await subscribed;

  const id = await backend.createGPGSignRequest({}, "push-test");
  await expect.poll(() => notifications(page, id)).toHaveLength(1);

  const click: ClickMessage = { click: { id, action: "approve" } };
  await page.evaluate(async (message) => {
    const registration = await navigator.serviceWorker.ready;
    registration.active!.postMessage(message);
  }, click);

  await expect
    .poll(async () => (await backend.pending()).map((r) => r.id))
    .not.toContain(id);
  await expect(historyRow(page, id)).toContainText(/approved/i);
  await expect.poll(() => notifications(page, id)).toHaveLength(0);
  await page.close();
});

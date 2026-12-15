import {
  expect,
  test as base,
  type LaunchOptions,
  type Page,
} from "@playwright/test";
import {
  buildOutput,
  clickInWorker,
  HelperProcess,
  parseJSONLine,
  pushSubscribed,
  startTestBackend,
  VERDICTS,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type { NotificationAction, RequestID } from "../src/lib/types.ts";
import { serviceWorkerURL } from "../src/lib/service-worker.ts";

// A real browser push client shows a pushed request, and its action answers it (ADR 0025).

// The push service that e2e/pushstub runs, as its ready line reports it.
class PushStub {
  private constructor(
    private readonly serverURL: URL,
    private readonly hellosURL: URL,
  ) {}

  /** Parses the stub's ready line. Returns undefined for any other line. */
  static parse(line: string): PushStub | undefined {
    const record = parseJSONLine(line);
    if (
      record === undefined ||
      typeof record.serverURL !== "string" ||
      typeof record.hellosURL !== "string"
    ) {
      return undefined;
    }
    return new PushStub(new URL(record.serverURL), new URL(record.hellosURL));
  }

  /** Firefox prefs that point its push client at the stub and grant notifications. */
  firefoxPrefs(): NonNullable<LaunchOptions["firefoxUserPrefs"]> {
    return {
      "dom.push.enabled": true,
      "dom.push.connection.enabled": true,
      "dom.push.serverURL": this.serverURL.href,
      "dom.push.testing.allowInsecureServerURL": true,
      "permissions.default.desktop-notification": 1,
    };
  }

  /** Returns how many hellos browsers have sent. Errors when the stub refuses. */
  async hellos(): Promise<number> {
    const res = await fetch(this.hellosURL);
    if (!res.ok) throw new Error(`GET ${this.hellosURL} failed: ${res.status}`);
    return (await res.json()) as number;
  }
}

const test = base.extend<object, { pushStub: PushStub; backend: TestBackend }>({
  pushStub: [
    // eslint-disable-next-line no-empty-pattern -- Playwright reads a fixture's dependencies from this pattern
    async ({}, use) => {
      const stub = await HelperProcess.start({
        path: buildOutput("pushstub"),
        readyOn: "stdout",
        parseReady: PushStub.parse,
      });
      try {
        await use(stub.ready);
      } finally {
        await stub.stop();
      }
    },
    { scope: "worker" },
  ],
  launchOptions: [
    async ({ launchOptions, pushStub }, use) =>
      use({
        ...launchOptions,
        firefoxUserPrefs: {
          ...launchOptions.firefoxUserPrefs,
          ...pushStub.firefoxPrefs(),
        },
      }),
    { scope: "worker" },
  ],
  backend: [
    // eslint-disable-next-line no-empty-pattern -- Playwright reads a fixture's dependencies from this pattern
    async ({}, use) => {
      const backend = await startTestBackend();
      try {
        await use(backend);
      } finally {
        await backend.cleanup();
      }
    },
    { scope: "worker" },
  ],
});

// Only Firefox lets a test point its push client at another push service.
test.skip(({ browserName }) => browserName !== "firefox");

// Opens the web UI and waits for the browser's push client to say hello,
// because Firefox loses a subscribe made before that (task Tbe6wg).
async function startPushClient(
  page: Page,
  backend: TestBackend,
  pushStub: PushStub,
): Promise<void> {
  await page.goto(backend.url);
  await page.evaluate(async (url) => {
    const registration = await navigator.serviceWorker.register(url);
    void registration.pushManager.getSubscription();
  }, serviceWorkerURL);
  await expect.poll(() => pushStub.hellos()).toBeGreaterThan(0);
}

declare global {
  interface Notification {
    readonly actions: readonly NotificationAction[];
  }
}

// What a shown notification carries.
interface Shown {
  title: string;
  actions: string[];
}

// Returns the service worker's notifications for the request.
function notifications(page: Page, id: RequestID): Promise<Shown[]> {
  return page.evaluate(async (tag) => {
    const registration = await navigator.serviceWorker.ready;
    return (await registration.getNotifications({ tag })).map((n) => ({
      title: n.title,
      actions: n.actions.map((a) => a.action),
    }));
  }, id);
}

test("the worker shows a pushed request with its actions, a click on an action answers it, and the ended push closes it", async ({
  page,
  backend,
  pushStub,
}) => {
  await startPushClient(page, backend, pushStub);
  const subscribed = pushSubscribed(page);
  await backend.authenticate(page);
  await subscribed;

  const id = await backend.createGPGSignRequest({}, "push-test");
  const { action } = (await backend.pending()).find((r) => r.id === id)!;
  await expect
    .poll(() => notifications(page, id))
    .toEqual([{ title: action, actions: VERDICTS }]);

  await clickInWorker(page, { click: { id, action: "approve" } });

  await backend.expectAnswered(page, id, "approve");
  await expect
    .poll(() => notifications(page, id), { timeout: 10_000 })
    .toEqual([]);
});

// Returns the endpoint of the worker's push subscription, or undefined when it has none.
function endpoint(page: Page): Promise<string | undefined> {
  return page.evaluate(async () => {
    const registration = await navigator.serviceWorker.ready;
    return (await registration.pushManager.getSubscription())?.endpoint;
  });
}

// Firefox drops a subscription whose pushes show nothing (ADR 0025). The test
// runs in a persistent context, since Firefox charges every push in the
// container that each new context gets.
test("requests that end do not spend the subscription", async ({
  backend,
  pushStub,
  launchOptions,
  playwright,
}, testInfo) => {
  test.setTimeout(120_000);
  const context = await playwright.firefox.launchPersistentContext(
    testInfo.outputPath("profile"),
    launchOptions,
  );
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    await startPushClient(page, backend, pushStub);
    const subscribed = pushSubscribed(page);
    await backend.authenticate(page);
    await subscribed;
    const before = await endpoint(page);
    await page.goto("about:blank");

    for (let i = 0; i < 10; i++) {
      const id = await backend.createGPGSignRequest({}, "push-test");
      await page.waitForTimeout(1000);
      await backend.resolve(id, "approve");
      await page.waitForTimeout(4000);
    }

    // The worker's own script is a page of the site that does not subscribe again.
    await page.goto(new URL(serviceWorkerURL, backend.url).href);
    expect(await endpoint(page)).toBe(before);
  } finally {
    await context.close();
  }
});

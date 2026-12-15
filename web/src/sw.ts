// smell: repeats tsconfig.sw.json's lib, kept since editors open sw.ts with no tsconfig.
// Fix when tsconfig.json references tsconfig.sw.json.
/// <reference lib="webworker" />
// Shows each pushed request as a notification whose actions answer it
// (ADR 0025).
import { approve, deny } from "./lib/api";
import { parseJSON, parseReceived } from "./lib/json";
import { endedShownFor } from "./lib/service-worker";
import {
  ClickMessage,
  type NotificationAction,
  PushMessage,
  type RequestID,
  type Verdict,
} from "./lib/types";

declare const self: ServiceWorkerGlobalScope;

type PushKind = PushMessage["event"];
type PushOf<E extends PushKind> = Extract<PushMessage, { event: E }>;

declare global {
  // TypeScript's lib leaves out the actions that a service worker's
  // notification takes.
  interface NotificationOptions {
    actions?: NotificationAction[];
  }
}

// The verdicts that a notification offers as its actions (ADR 0025).
const verdicts: {
  [V in Verdict]: { action: V; title: string; answer: typeof approve };
} = {
  approve: { action: "approve", title: "Approve", answer: approve },
  deny: { action: "deny", title: "Deny", answer: deny },
};
const actions: NotificationAction[] = Object.values(verdicts).map(
  ({ action, title }) => ({ action, title }),
);

// Returns the verdict that the action names. A tap on the notification itself
// names none.
function verdictOf(action: string | undefined): Verdict | undefined {
  return action !== undefined && Object.hasOwn(verdicts, action)
    ? (action as Verdict)
    : undefined;
}

self.addEventListener("install", () => void self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  const m = parseReceived("push", PushMessage, parseJSON(e.data?.text() ?? ""));
  if (m !== undefined) e.waitUntil(dispatch(m));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(click(e.notification.tag, verdictOf(e.action)));
});

self.addEventListener("message", (e) => {
  const m = parseReceived("message", ClickMessage, e.data);
  if (m !== undefined)
    e.waitUntil(click(m.click.id, verdictOf(m.click.action)));
});

// What a notification calls a request.
const approvalRequest = "Approval request";

// A request's notification stays until just after the request ends, since
// browsers drop a subscription whose pushes show nothing (ADR 0025).
const onPush: { [E in PushKind]: (m: PushOf<E>) => Promise<void> } = {
  created: (m) =>
    self.registration.showNotification(m.action ?? approvalRequest, {
      body: m.requester,
      tag: m.id,
      requireInteraction: true,
      actions,
    }),
  ended: async (m) => {
    await showEnded(m.id);
    // The close is not awaited, since Chrome checks once the push is handled (ADR 0025).
    setTimeout(() => void closeNotifications(m.id), endedShownFor);
  },
};

async function showEnded(id: RequestID): Promise<void> {
  const [shown] = await notificationsOf(id);
  await self.registration.showNotification(shown?.title ?? approvalRequest, {
    body: `${approvalRequest} ended`,
    tag: id,
    silent: true,
  });
}

async function closeNotifications(id: RequestID): Promise<void> {
  for (const n of await notificationsOf(id)) n.close();
}

function notificationsOf(id: RequestID): Promise<Notification[]> {
  return self.registration.getNotifications({ tag: id });
}

function dispatch<E extends PushKind>(m: PushOf<E> & { event: E }) {
  return onPush[m.event](m);
}

// Answers the request with the given verdict. Opens the request in the web UI
// instead when there is no verdict or the answer fails (ADR 0025).
async function click(id: RequestID, verdict?: Verdict): Promise<void> {
  if (verdict !== undefined) {
    try {
      await verdicts[verdict].answer(id);
      return;
    } catch {
      // The opened page says why, such as an ended request or an expired session.
    }
  }
  await self.clients.openWindow(`/?request=${encodeURIComponent(id)}`);
}

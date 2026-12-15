/// <reference lib="webworker" />
// Shows each pushed request as a notification whose actions answer it
// (ADR 0025).
import { approve, deny } from "./lib/api";
import type { PushMessage, RequestID } from "./lib/types";

declare const self: ServiceWorkerGlobalScope;

type PushKind = PushMessage["event"];
type PushOf<E extends PushKind> = Extract<PushMessage, { event: E }>;

declare global {
  // TypeScript's lib leaves out the actions that a service worker's
  // notification takes.
  interface NotificationOptions {
    actions?: { action: string; title: string }[];
  }
}

// The verdicts that a notification offers as its actions (ADR 0025).
const verdicts = {
  approve: { title: "Approve", answer: approve },
  deny: { title: "Deny", answer: deny },
} as const;
export type Verdict = keyof typeof verdicts;
const actions = Object.entries(verdicts).map(([action, v]) => ({
  action,
  title: v.title,
}));

// Returns the verdict that the action names. A tap on the notification itself
// names none.
function verdictOf(action: string | undefined): Verdict | undefined {
  return action !== undefined && Object.hasOwn(verdicts, action)
    ? (action as Verdict)
    : undefined;
}

// A tap on a notification, which a test posts to the worker since it cannot
// tap one. Every build accepts it, since it grants nothing that the cookie
// does not (ADR 0025).
export type ClickMessage = { click: { id: RequestID; action?: string } };

self.addEventListener("install", () => void self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  const m = e.data?.json() as PushMessage | undefined;
  if (m !== undefined) e.waitUntil(dispatch(m));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(click(e.notification.tag, verdictOf(e.action)));
});

self.addEventListener("message", (e) => {
  const m = e.data as ClickMessage;
  if (m?.click !== undefined)
    e.waitUntil(click(m.click.id, verdictOf(m.click.action)));
});

// Shows a created request, and closes its notification once it ends
// (ADR 0025).
const onPush: { [E in PushKind]: (m: PushOf<E>) => Promise<void> } = {
  created: (m) =>
    self.registration.showNotification(m.action ?? "New request", {
      body: m.requester,
      tag: m.id,
      requireInteraction: true,
      actions,
    }),
  ended: async (m) => {
    for (const n of await self.registration.getNotifications({ tag: m.id }))
      n.close();
  },
};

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

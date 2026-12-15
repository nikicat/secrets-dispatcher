/// <reference lib="webworker" />
// The service worker: it shows each pushed request as a notification whose
// actions answer it (ADR 0025).
import { approve, deny } from "./lib/api";
import type { PushMessage, RequestID } from "./lib/types";

declare const self: ServiceWorkerGlobalScope;

// The answers that a notification offers, by the action that names each.
const verdicts = {
  approve: { title: "Approve", answer: approve },
  deny: { title: "Deny", answer: deny },
} as const;
type Verdict = keyof typeof verdicts;

// A tap on the notification, or one of its actions, as a test sends it to the
// worker, which a page cannot otherwise do.
export type ClickMessage = { click: { id: RequestID; action: string } };

self.addEventListener("install", () => void self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  const m = e.data?.json() as PushMessage | undefined;
  if (m !== undefined) e.waitUntil(show(m));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(click(e.notification.tag, e.action));
});

self.addEventListener("message", (e) => {
  const m = e.data as ClickMessage;
  if (m?.click !== undefined) e.waitUntil(click(m.click.id, m.click.action));
});

// Shows a created request, or closes the notification of one that ended.
async function show(m: PushMessage): Promise<void> {
  switch (m.event) {
    case "created":
      return self.registration.showNotification(m.action ?? "New request", {
        body: m.requester,
        tag: m.id,
        requireInteraction: true,
        actions: Object.entries(verdicts).map(([action, v]) => ({
          action,
          title: v.title,
        })),
      } as NotificationOptions);
    case "ended":
      for (const n of await self.registration.getNotifications({ tag: m.id }))
        n.close();
  }
}

// Answers the request as the action says, and opens it when there is no
// action or the answer fails.
async function click(id: RequestID, action: string): Promise<void> {
  if (action in verdicts) {
    try {
      await verdicts[action as Verdict].answer(id);
      return;
    } catch {
      // The request may have ended, or the session expired; the page says which.
    }
  }
  await self.clients.openWindow(`/?request=${encodeURIComponent(id)}`);
}

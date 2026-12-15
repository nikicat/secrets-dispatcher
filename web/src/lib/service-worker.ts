import { z } from "zod";
import type { RequestID } from "./types.ts";

// The service worker's URL, with no hash. It sits at the root, so its scope
// covers every page of the web UI.
export const serviceWorkerURL = "/sw.js";

// How long after each push Firefox checks for a shown notification, in milliseconds (ADR 0025).
const firefoxCheckDelay = 3_000;

// How long an ended request's notification stays, in milliseconds, past Firefox's check.
export const endedShownFor = firefoxCheckDelay + 2_000;

// A notification's data: when it was shown, since Firefox's Notification has no timestamp.
const Shown = z.object({ at: z.number() });

// Shows a notification that records when it was shown.
export function showNotification(
  registration: ServiceWorkerRegistration,
  title: string,
  options: NotificationOptions,
): Promise<void> {
  const data: z.infer<typeof Shown> = { at: Date.now() };
  return registration.showNotification(title, { ...options, data });
}

// Closes the request's notifications, each once Firefox's check of its push has passed (ADR 0025).
export async function closeNotifications(
  registration: ServiceWorkerRegistration,
  id: RequestID,
): Promise<void> {
  const shown = await notificationsOf(registration, id);
  await Promise.all(shown.map(closeAfterCheck));
}

async function closeAfterCheck(n: Notification): Promise<void> {
  const at = Shown.safeParse(n.data).data?.at ?? Date.now();
  const left = at + firefoxCheckDelay - Date.now();
  if (left > 0) await new Promise((done) => setTimeout(done, left));
  n.close();
}

// The notifications that the registration shows for the request.
export function notificationsOf(
  registration: ServiceWorkerRegistration,
  id: RequestID,
): Promise<Notification[]> {
  return registration.getNotifications({ tag: id });
}

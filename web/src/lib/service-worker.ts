import type { RequestID } from "./types.ts";

// The service worker's URL, with no hash. It sits at the root, so its scope
// covers every page of the web UI.
export const serviceWorkerURL = "/sw.js";

// How long after each push Firefox checks for a shown notification, in milliseconds (ADR 0025).
const firefoxCheckDelay = 3_000;

// How long an ended request's notification stays, in milliseconds, past Firefox's check.
export const endedShownFor = firefoxCheckDelay + 2_000;

// Closes the notifications that the registration shows for the request.
export async function closeNotifications(
  registration: ServiceWorkerRegistration,
  id: RequestID,
): Promise<void> {
  for (const n of await notificationsOf(registration, id)) n.close();
}

// The notifications that the registration shows for the request.
export function notificationsOf(
  registration: ServiceWorkerRegistration,
  id: RequestID,
): Promise<Notification[]> {
  return registration.getNotifications({ tag: id });
}

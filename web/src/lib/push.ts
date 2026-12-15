// Subscribes this browser to Web Push with its session, so the service worker
// can tell it of requests while the page sleeps (ADR 0025).
import { deletePushSubscription, setPushSubscription } from "./api";
import { serviceWorkerURL } from "./service-worker";
import type { VAPIDPublicKey } from "./types";

// Checks whether this browser can take pushes.
export function isSupported(): boolean {
  return "serviceWorker" in navigator && "PushManager" in window;
}

// Subscribes this browser and gives the subscription to its session.
export async function subscribe(key: VAPIDPublicKey): Promise<void> {
  const registration = await navigator.serviceWorker.register(serviceWorkerURL);
  await navigator.serviceWorker.ready;
  const subscription =
    (await registration.pushManager.getSubscription()) ??
    (await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: key,
    }));
  await setPushSubscription(subscription.toJSON());
}

// Ends this browser's subscription, here and in its session.
export async function unsubscribe(): Promise<void> {
  const registration = await navigator.serviceWorker.getRegistration();
  await (await registration?.pushManager.getSubscription())?.unsubscribe();
  await deletePushSubscription();
}

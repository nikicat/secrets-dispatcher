import type { PendingRequest } from "./types";
import { headline, typeLabel } from "./payload";
import { requesterText } from "./requester";

/**
 * Browser notification service for approval requests.
 * Only shows notifications when the page is not visible (user is on another tab).
 */

let permissionState: NotificationPermission = "default";

/**
 * Check if browser notifications are supported.
 */
export function isSupported(): boolean {
  return "Notification" in window;
}

/**
 * Request permission to show notifications.
 * Returns true if permission is granted.
 */
export async function requestPermission(): Promise<boolean> {
  if (!isSupported()) {
    return false;
  }

  permissionState = Notification.permission;

  if (permissionState === "granted") {
    return true;
  }

  if (permissionState === "denied") {
    return false;
  }

  // Request permission
  permissionState = await Notification.requestPermission();
  return permissionState === "granted";
}

/**
 * Check if notifications are enabled (permission granted).
 */
export function isEnabled(): boolean {
  return isSupported() && Notification.permission === "granted";
}

/**
 * Show a notification for a new approval request.
 * Only shows if the page is hidden and notifications are enabled.
 */
export function showRequestNotification(request: PendingRequest): void {
  // Only notify if page is hidden (user is on another tab)
  if (!document.hidden) {
    return;
  }

  if (!isEnabled()) {
    return;
  }

  const title = `${typeLabel(request.type)} request`;
  const body = formatBody(request);

  // Use window.Notification to ensure we use the (potentially mocked) global
  const NotificationCtor = window.Notification;
  const notification = new NotificationCtor(title, {
    body,
    icon: "/favicon.ico",
    tag: request.id, // Prevents duplicate notifications for same request
    requireInteraction: true, // Keep notification visible until user interacts
  });

  // Focus the tab when notification is clicked
  notification.onclick = () => {
    window.focus();
    notification.close();
  };
}

// Returns what the request does and to what, the other facts, then who asks.
function formatBody(request: PendingRequest): string {
  const lines = [
    headline(request),
    request.description,
    `From: ${requesterText(request.requester)}`,
  ];
  return lines.filter((l) => l !== "").join("\n");
}

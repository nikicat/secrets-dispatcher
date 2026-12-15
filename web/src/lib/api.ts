import type { z } from "zod";
import { JSONText } from "./json";
import {
  ActionResponse,
  ErrorResponse,
  PendingListResponse,
  type RequestID,
  type RuleDuration,
  type RuleID,
  StatusResponse,
} from "./types";

const API_BASE = "/api/v1";

/** Returns the URL path of an API path given relative to the API base. */
export function apiPath(path: string): string {
  return `${API_BASE}${path}`;
}

// The API path of the session's push subscription (ADR 0025).
export const PUSH_PATH = "/push";

class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }

  /** Returns the error for a failed response, with its body's message or "HTTP <status>". */
  static async from(response: Response): Promise<ApiError> {
    const body = JSONText.pipe(ErrorResponse).safeParse(await response.text());
    return new ApiError(
      response.status,
      body.data?.error ?? `HTTP ${response.status}`,
    );
  }
}

/** Returns the API's message for the given failure, or the fallback for any other. */
export function failureMessage(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

// Returns the body of the API call, parsed by its schema (ADR 0029). Errors
// with ApiError when the call fails, and with a ZodError when the body is not
// JSON or does not match the schema.
async function request<S extends z.ZodType>(
  schema: S,
  path: string,
  options: RequestInit = {},
): Promise<z.infer<S>> {
  const response = await fetch(apiPath(path), {
    ...options,
    credentials: "include", // Include cookies
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
  });

  if (!response.ok) throw await ApiError.from(response);

  return JSONText.pipe(schema).parse(await response.text());
}

/**
 * Exchange a JWT token for a session cookie.
 * Returns true if successful, false if the token was invalid.
 */
export async function exchangeToken(jwt: string): Promise<boolean> {
  try {
    const response = await fetch(apiPath("/auth"), {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ token: jwt }),
    });
    return response.ok;
  } catch {
    return false;
  }
}

/**
 * Get the current server status.
 * Returns null if unauthenticated.
 */
export async function getStatus(): Promise<StatusResponse | null> {
  try {
    return await request(StatusResponse, "/status");
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      return null;
    }
    throw e;
  }
}

/**
 * Get the list of pending approval requests.
 */
export async function getPending(): Promise<PendingListResponse> {
  return request(PendingListResponse, "/pending");
}

/**
 * Approve a pending request by ID.
 */
export async function approve(id: RequestID): Promise<ActionResponse> {
  return request(ActionResponse, `/pending/${id}/approve`, {
    method: "POST",
  });
}

/**
 * Approve a pending request and create a temporary rule for similar future requests.
 */
export async function approveAndAddRule(
  id: RequestID,
  duration: RuleDuration,
): Promise<ActionResponse> {
  return request(ActionResponse, `/pending/${id}/approve-and-add-rule`, {
    method: "POST",
    body: JSON.stringify({ duration }),
  });
}

/**
 * Deny a pending request by ID.
 */
export async function deny(id: RequestID): Promise<ActionResponse> {
  return request(ActionResponse, `/pending/${id}/deny`, {
    method: "POST",
  });
}

/**
 * Add the temporary rule made from a cancelled request.
 */
export async function createRule(
  requestId: RequestID,
  duration: RuleDuration,
): Promise<ActionResponse> {
  return request(ActionResponse, "/rules", {
    method: "POST",
    body: JSON.stringify({ request_id: requestId, duration }),
  });
}

/**
 * Delete a rule that an approval made, by ID.
 */
export async function deleteRule(id: RuleID): Promise<ActionResponse> {
  return request(ActionResponse, `/rules/${id}`, {
    method: "DELETE",
  });
}

/**
 * Gives this browser's push subscription to its session (ADR 0025).
 */
export async function setPushSubscription(
  subscription: PushSubscriptionJSON,
): Promise<ActionResponse> {
  return request(ActionResponse, PUSH_PATH, {
    method: "PUT",
    body: JSON.stringify(subscription),
  });
}

/**
 * Drops the session's push subscription.
 */
export async function deletePushSubscription(): Promise<ActionResponse> {
  return request(ActionResponse, PUSH_PATH, { method: "DELETE" });
}

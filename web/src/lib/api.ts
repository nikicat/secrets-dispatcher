import type {
  ActionResponse,
  ErrorResponse,
  PendingListResponse,
  RequestID,
  RuleID,
  StatusResponse,
} from "./types";
import type { RuleDuration } from "./settings";

const API_BASE = "/api/v1";

class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
): Promise<T | null> {
  const url = `${API_BASE}${path}`;
  const response = await fetch(url, {
    ...options,
    credentials: "include", // Include cookies
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
  });

  if (response.status === 401) {
    return null; // Unauthenticated
  }

  if (!response.ok) {
    const error = (await response.json()) as ErrorResponse;
    throw new ApiError(response.status, error.error);
  }

  return response.json() as Promise<T>;
}

/**
 * Exchange a JWT token for a session cookie.
 * Returns true if successful, false if the token was invalid.
 */
export async function exchangeToken(jwt: string): Promise<boolean> {
  try {
    const response = await fetch(`${API_BASE}/auth`, {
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
  return request<StatusResponse>("/status");
}

/**
 * Get the list of pending approval requests.
 * Throws if unauthenticated.
 */
export async function getPending(): Promise<PendingListResponse> {
  const result = await request<PendingListResponse>("/pending");
  if (result === null) {
    throw new ApiError(401, "Unauthenticated");
  }
  return result;
}

/**
 * Approve a pending request by ID.
 */
export async function approve(id: RequestID): Promise<ActionResponse> {
  const result = await request<ActionResponse>(`/pending/${id}/approve`, {
    method: "POST",
  });
  if (result === null) {
    throw new ApiError(401, "Unauthenticated");
  }
  return result;
}

/**
 * Approve a pending request and create a temporary rule for similar future requests.
 */
export async function approveAndAddRule(
  id: RequestID,
  duration: RuleDuration,
): Promise<ActionResponse> {
  const result = await request<ActionResponse>(
    `/pending/${id}/approve-and-add-rule`,
    {
      method: "POST",
      body: JSON.stringify({ duration }),
    },
  );
  if (result === null) {
    throw new ApiError(401, "Unauthenticated");
  }
  return result;
}

/**
 * Deny a pending request by ID.
 */
export async function deny(id: RequestID): Promise<ActionResponse> {
  const result = await request<ActionResponse>(`/pending/${id}/deny`, {
    method: "POST",
  });
  if (result === null) {
    throw new ApiError(401, "Unauthenticated");
  }
  return result;
}

/**
 * Add the temporary rule made from a cancelled request.
 */
export async function createRule(
  requestId: RequestID,
  duration: RuleDuration,
): Promise<ActionResponse> {
  const result = await request<ActionResponse>("/rules", {
    method: "POST",
    body: JSON.stringify({ request_id: requestId, duration }),
  });
  if (result === null) {
    throw new ApiError(401, "Unauthenticated");
  }
  return result;
}

/**
 * Delete a rule that an approval made, by ID.
 */
export async function deleteRule(id: RuleID): Promise<ActionResponse> {
  const result = await request<ActionResponse>(`/rules/${id}`, {
    method: "DELETE",
  });
  if (result === null) {
    throw new ApiError(401, "Unauthenticated");
  }
  return result;
}

export { ApiError };

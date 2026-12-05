import type {
  AutoApproveScope,
  RequestRecord,
  RequestType,
  SecretObject,
} from "./types";

// The label that the web UI shows for each request type (ADR 0016).
export const requestTypeLabels: Record<RequestType, string> = {
  get_secret: "Secret",
  unlock: "Unlock",
  write: "Write",
  delete: "Delete",
  search: "Search",
  ssh_sign: "SSH Sign",
  gpg_sign: "GPG Sign",
  http_request: "HTTP",
};

// Returns the type's label, or the type's own name for a type that a newer
// daemon sends (ADR 0016).
export function typeLabel(type: RequestType): string {
  return requestTypeLabels[type] ?? type;
}

// Returns the scope of the rule that the auto-approve choice adds, or
// undefined when the request does not offer that choice.
export function autoApproveScope(
  request: RequestRecord,
): AutoApproveScope | undefined {
  for (const choice of request.choices) {
    if (choice.id === "auto_approve") {
      return choice.scope;
    }
  }
  return undefined;
}

// Returns the Secret Service objects that the request names, or none for a
// kind that names none.
export function secretObjects(request: RequestRecord): SecretObject[] {
  switch (request.type) {
    case "get_secret":
    case "unlock":
      return request.data.objects;
    case "write":
    case "delete":
      return [request.data.object];
    default:
      return [];
  }
}

// Returns what an auto-approve rule's scope covers, as the rows of a
// PropsTable.
export function scopeProps(scope: AutoApproveScope): {
  collection?: string;
  attributes?: Record<string, string>;
} {
  switch (scope.request_type) {
    case "ssh_sign": {
      const { fingerprint, destination } = scope.data;
      return {
        attributes: destination
          ? { key: fingerprint, host: destination }
          : { key: fingerprint },
      };
    }
    case "gpg_sign":
      return {};
    case "search":
      return { attributes: scope.data.attributes };
    case "http_request":
      return { attributes: { ...scope.data } };
    default:
      return scope.data;
  }
}

// Mirrors Go AutoApproveScope.Equal, which decides whether approving a request
// resets a rule's timer or adds a rule. Both scopes come from the daemon, which
// writes equal data as equal JSON.
export function scopeEqual(a: AutoApproveScope, b: AutoApproveScope): boolean {
  return (
    a.invoker_exe === b.invoker_exe &&
    a.request_type === b.request_type &&
    JSON.stringify(a.data) === JSON.stringify(b.data)
  );
}

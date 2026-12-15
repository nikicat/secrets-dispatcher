import type {
  GPGSignInfo,
  HTTPRequestPayload,
  MadeRule,
  RequestRecord,
  Rule,
  RequestType,
  SecretObject,
} from "./types";
import type { Rows } from "./PropsTable.svelte";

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

// The label of the person that a GPG signing request names.
export const signerLabels: Record<GPGSignInfo["kind"], string> = {
  commit: "Author",
  tag: "Tagger",
  push: "Pusher",
};

// A request that names secret items.
export type SecretItemsRequest = Extract<
  RequestRecord,
  { type: "get_secret" | "unlock" | "write" | "delete" }
>;

export const secretsHeadings: Record<SecretItemsRequest["type"], string> = {
  get_secret: "Requested Secrets",
  unlock: "Requested Secrets",
  write: "Items to Write",
  delete: "Items to Delete",
};

export function isSecretItems(
  request: RequestRecord,
): request is SecretItemsRequest {
  return Object.hasOwn(secretsHeadings, request.type);
}

// Returns the request's type as the daemon named it.
export function typeName(request: RequestRecord): string {
  return request.type === "other" ? request.sent_type : request.type;
}

// Returns the type's label, or the type's own name for a type that a newer
// daemon sends (ADR 0016).
export function typeLabel(request: RequestRecord): string {
  return request.type === "other"
    ? request.sent_type
    : requestTypeLabels[request.type];
}

// Returns the rule that the add_rule choice adds, or undefined when the
// request does not offer that choice.
export function ruleToAdd(request: RequestRecord): Rule | undefined {
  for (const choice of request.choices) {
    if (choice.id === "add_rule") {
      return choice.rule;
    }
  }
  return undefined;
}

// Returns the action and the target as one line, such as "Merge PR alice/x#42".
export function headline(request: RequestRecord): string {
  return `${request.action} ${request.target}`.trim();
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

// Shows several values, such as a list of globs, in one table cell.
function listed(values: string[]): string {
  return values.join(", ");
}

// Returns the parameters that a rule matches, as rows of a PropsTable. The
// rule's badge shows its operations.
export function ruleParams(rule: Rule): Rows {
  const rows: Rows = {};
  for (const [name, globs] of Object.entries(rule.params ?? {})) {
    rows[name] = listed(globs);
  }
  return rows;
}

// Returns an HTTP request's operation, parameters and request line as rows.
export function httpRequestRows(data: HTTPRequestPayload): Rows {
  const rows: Rows = { operation: data.operation };
  for (const p of data.params ?? []) {
    rows[p.name] = listed(p.values);
  }
  rows.request = `${data.method} ${data.url}`;
  return rows;
}

// Returns the part of a rule's process matcher that the UI shows: the
// invoker's file name, or else the first glob it sets.
export function ruleProcess(rule: Rule): string | undefined {
  const p = rule.process;
  if (p?.invoker) return p.invoker.split("/").pop();
  return p?.name ?? p?.exe ?? p?.args ?? p?.cwd ?? p?.unit;
}

// Returns the client globs of a rule as one table cell.
export function ruleClient(rule: Rule): string {
  return listed(rule.client);
}

// Checks whether the rule that an approval made is the given rule, as Go
// Manager.addMadeRule does to decide whether approving a request resets a
// rule's timer or adds a rule. Both come from the daemon, which writes equal
// rules as equal JSON.
export function isMadeFrom(made: MadeRule, rule: Rule): boolean {
  // JSON.stringify leaves out the keys set to undefined.
  const decision = { ...made, id: undefined, expires_at: undefined };
  return JSON.stringify(decision) === JSON.stringify(rule);
}

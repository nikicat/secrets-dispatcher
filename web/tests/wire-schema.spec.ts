import { expect, test } from "@playwright/test";
import {
  ActionResponse,
  ErrorResponse,
  PendingListResponse,
  PushMessage,
  StatusResponse,
  WSMessage,
} from "../src/lib/types";
import * as push from "./push-golden.ts";
import * as wire from "./wire-golden.ts";

// The WebSocket messages of the golden that Go writes.
const messages = Object.entries(wire).filter(([, value]) => "type" in value);

for (const [name, message] of messages) {
  test(`the schema parses Go's ${name} message unchanged`, () => {
    expect(WSMessage.parse(message)).toEqual(message);
  });
}

// The HTTP response bodies of the golden, with the schema of each.
const bodies = [
  ["status", StatusResponse, wire.status],
  ["pendingList", PendingListResponse, wire.pendingList],
  ["actionResponse", ActionResponse, wire.actionResponse],
  ["errorResponse", ErrorResponse, wire.errorResponse],
] as const;

for (const [name, schema, body] of bodies) {
  test(`the schema parses Go's ${name} body unchanged`, () => {
    expect(schema.parse(body)).toEqual(body);
  });
}

for (const [name, message] of Object.entries(push)) {
  test(`the schema parses Go's ${name} push unchanged`, () => {
    expect(PushMessage.parse(message)).toEqual(message);
  });
}

test("a list Go encodes as null parses as empty", () => {
  const parsed = WSMessage.parse({
    ...wire.snapshot,
    requests: null,
    made_rules: null,
  });
  expect(parsed).toMatchObject({ requests: [], made_rules: [] });
});

test("a message of an unknown type fails", () => {
  expect(WSMessage.safeParse({ type: "newer_event" }).success).toBe(false);
});

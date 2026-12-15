import { z } from "zod";

/** Returns the JSON value of text, or undefined when it is not JSON. */
export function parseJSON(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Returns a received message as its schema parses it, or undefined after
 * logging why it does not parse (ADR 0029).
 */
export function parseReceived<S extends z.ZodType>(
  what: string,
  schema: S,
  value: unknown,
): z.infer<S> | undefined {
  const result = schema.safeParse(value);
  if (result.success) return result.data;
  console.error(`Dropped a ${what}:`, z.prettifyError(result.error), value);
  return undefined;
}

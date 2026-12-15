import { z } from "zod";

/** JSON text, parsed to its value. */
export const JSONText = z.string().transform((text, ctx): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    ctx.issues.push({ code: "custom", message: "Not JSON", input: text });
    return z.NEVER;
  }
});

/**
 * Returns a received message parsed by its schema. Logs one that does not
 * parse, and returns undefined for it (ADR 0029).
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

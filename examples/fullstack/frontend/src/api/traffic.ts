/** Every API call the page makes, for the request panel. Secrets are removed
 * before an entry is stored, so they never reach the screen. */

export interface Traffic {
  id: number;
  method: string;
  path: string;
  status: number;
  ms: number;
  request: unknown;
  response: unknown;
}

const LIMIT = 50;
const SECRET = /password|token|secret|code|binding|provisioning_uri|authorization_url|^state$|challenge|credential|signature/i;
// Contains "token" or "code" but says nothing secret.
const HARMLESS = new Set(["token_type", "recovery_codes_remaining"]);

export function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redact);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, inner]) => [
      key,
      SECRET.test(key) && !HARMLESS.has(key) && inner !== null ? "(hidden)" : redact(inner),
    ]),
  );
}

let entries: readonly Traffic[] = [];
let nextId = 1;
const listeners = new Set<() => void>();

function update(next: readonly Traffic[]) {
  entries = next;
  for (const listener of listeners) listener();
}

export const traffic = {
  record(entry: Omit<Traffic, "id">) {
    const safe = {
      ...entry,
      id: nextId++,
      request: redact(entry.request),
      response: redact(entry.response),
    };
    update([safe, ...entries].slice(0, LIMIT));
  },
  clear: () => update([]),
  list: () => entries,
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => void listeners.delete(listener);
  },
};

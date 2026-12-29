import { traffic } from "./traffic";

const BASE = "/api/v1";
const CSRF_COOKIE = "demo_csrf";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

interface Options {
  body?: unknown;
  /** False for routes where 401 means "wrong credentials", not "session expired". */
  renew?: boolean;
  /** False keeps a call out of the request panel. */
  record?: boolean;
}

interface Reply {
  response: Response;
  data: unknown;
}

let onSignedOut = () => {};
export function whenSignedOut(callback: () => void) {
  onSignedOut = callback;
}

function readCookie(name: string): string | undefined {
  const pair = document.cookie.split("; ").find((c) => c.startsWith(`${name}=`));
  return pair?.slice(name.length + 1);
}

async function send(method: string, path: string, options: Options): Promise<Reply> {
  const headers: Record<string, string> = {};
  const csrf = readCookie(CSRF_COOKIE);
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";

  const started = performance.now();
  const response = await fetch(BASE + path, {
    method,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  }).catch(() => {
    throw new Error("Could not reach the server. Check your connection and try again.");
  });
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    // A proxy in front of the API can answer with an HTML error page.
  }
  if (options.record !== false) {
    traffic.record({
      method,
      path: BASE + path,
      status: response.status,
      ms: Math.round(performance.now() - started),
      request: options.body ?? null,
      response: data,
    });
  }
  return { response, data };
}

/** The CSRF cookie is signed with the server's secret, so changing the secret
 * leaves browsers holding one that no longer verifies. Drop it and get another. */
async function sendWithCsrf(method: string, path: string, options: Options): Promise<Reply> {
  const reply = await send(method, path, options);
  if (reply.response.status !== 403 || !detailOf(reply.data)?.startsWith("CSRF")) return reply;
  document.cookie = `${CSRF_COOKIE}=; Max-Age=0; path=/`;
  await send("GET", "/meta", { record: false });
  return send(method, path, options);
}

/** One tab at a time. Two tabs refreshing with the same token looks like theft
 * to the server, which answers by ending the session. */
function inTurn<T>(work: () => Promise<T>): Promise<T> {
  return navigator.locks ? navigator.locks.request("demo-refresh", work) : work();
}

async function renewAndRetry(retry: () => Promise<Reply>): Promise<Reply> {
  return inTurn(async () => {
    // Another tab may have renewed the session while this one waited.
    const again = await retry();
    if (again.response.status !== 401) return again;
    const renewed = await sendWithCsrf("POST", "/auth/refresh", {});
    return renewed.response.ok ? retry() : again;
  });
}

export async function request<T>(method: string, path: string, options: Options = {}): Promise<T> {
  const attempt = () => sendWithCsrf(method, path, options);
  let reply = await attempt();
  if (reply.response.status === 401 && options.renew !== false) {
    reply = await renewAndRetry(attempt);
    if (reply.response.status === 401) onSignedOut();
  }
  if (!reply.response.ok) throw new ApiError(reply.response.status, explain(reply));
  return reply.data as T;
}

function detailOf(data: unknown): string | undefined {
  const detail = (data as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  // FastAPI reports invalid fields as a list.
  if (Array.isArray(detail)) return detail.map(explainField).join(" ");
  return undefined;
}

interface FieldError {
  type: string;
  loc: (string | number)[];
  msg: string;
}

function explainField({ type, loc, msg }: FieldError): string {
  const field = String(loc.at(-1)).replaceAll("_", " ");
  if (type === "string_too_short") return `The ${field} is empty or too short.`;
  if (type === "string_too_long") return `The ${field} is too long.`;
  return `${msg}.`;
}

function explain({ response, data }: Reply): string {
  if (response.status === 429) {
    const seconds = response.headers.get("Retry-After");
    return `Too many attempts. Try again in ${seconds ?? "60"} seconds.`;
  }
  return detailOf(data) ?? `The server answered with an error (${response.status}).`;
}

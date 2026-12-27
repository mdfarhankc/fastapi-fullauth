import { request } from "./client";
import type { OAuthStart, User } from "./types";

/** What was started, kept for the page the provider sends the user back to. */
interface Pending {
  provider: string;
  purpose: "sign-in" | "link";
  binding: string;
}

const KEY = "demo-oauth";
const LABELS: Record<string, string> = { google: "Google", github: "GitHub", demo: "Demo provider" };
export const providerName = (name: string) => LABELS[name] ?? name;

const redirectUri = (provider: string) => `${location.origin}/oauth/callback/${provider}`;

function leave(pending: Pending, start: OAuthStart) {
  // The binding proves the same browser started and finished. Never in a URL.
  sessionStorage.setItem(KEY, JSON.stringify({ ...pending, binding: start.binding }));
  location.assign(start.authorization_url);
}

export async function startSignIn(provider: string) {
  const query = new URLSearchParams({ redirect_uri: redirectUri(provider) });
  const start = await request<OAuthStart>("GET", `/auth/oauth/${provider}/authorize?${query}`);
  leave({ provider, purpose: "sign-in", binding: "" }, start);
}

export async function startLink(provider: string, password?: string) {
  const start = await request<OAuthStart>("POST", `/auth/oauth/${provider}/link/authorize`, {
    body: { redirect_uri: redirectUri(provider), current_password: password },
  });
  leave({ provider, purpose: "link", binding: "" }, start);
}

export async function finish(
  provider: string,
  params: URLSearchParams,
): Promise<{ purpose: "sign-in"; user: User } | { purpose: "link" }> {
  const saved = sessionStorage.getItem(KEY);
  sessionStorage.removeItem(KEY);
  const pending = saved ? (JSON.parse(saved) as Pending) : null;
  const code = params.get("code");
  const state = params.get("state");
  if (!pending || pending.provider !== provider || !code || !state) {
    throw new Error("The provider did not finish signing you in. Start again.");
  }
  const body = { code, state, binding: pending.binding };
  if (pending.purpose === "link") {
    await request("POST", `/auth/oauth/${provider}/link/callback`, { body });
    return { purpose: "link" };
  }
  const { user } = await request<{ user: User }>("POST", `/auth/oauth/${provider}/callback`, {
    body,
    renew: false,
  });
  return { purpose: "sign-in", user };
}

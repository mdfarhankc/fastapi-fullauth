import { request } from "./client";
import type * as T from "./types";

const enc = encodeURIComponent;
const post = <R = void>(path: string, body?: unknown) => request<R>("POST", path, { body });
/** For routes used while signed out, where 401 means the input was wrong. */
const submit = <R = void>(path: string, body?: unknown) =>
  request<R>("POST", path, { body, renew: false });
const get = <R>(path: string) => request<R>("GET", path);
const del = (path: string, body?: unknown) => request<void>("DELETE", path, { body });
const presence = (password?: string) => (password ? { current_password: password } : undefined);

export const api = {
  meta: () => get<T.Meta>("/meta"),
  me: () => get<T.User>("/auth/me"),

  register: (body: { email: string; password: string; display_name: string }) =>
    submit("/auth/register", body),
  login: (email: string, password: string) =>
    submit<T.SignInResult>("/auth/login", { email, password }),
  verifyCode: (mfa_token: string, code: string) =>
    submit<{ user: T.User }>("/auth/mfa/verify", { mfa_token, code }),
  logout: () => submit("/auth/logout"),

  requestReset: (email: string) => submit("/auth/password-reset/request", { email }),
  confirmReset: (token: string, new_password: string) =>
    submit("/auth/password-reset/confirm", { token, new_password }),
  requestVerification: () => post("/auth/verify-email/request"),
  confirmVerification: (token: string) => submit("/auth/verify-email/confirm", { token }),

  updateProfile: (display_name: string) =>
    request<T.User>("PATCH", "/auth/me", { body: { display_name } }),
  changePassword: (new_password: string, current_password?: string) =>
    post("/auth/change-password", { new_password, current_password }),
  deleteAccount: (password?: string) => del("/auth/me", presence(password)),

  sessions: () => get<T.SessionInfo[]>("/auth/sessions"),
  endSession: (id: string) => del(`/auth/sessions/${enc(id)}`),
  endOtherSessions: () => post<{ detail: string }>("/auth/sessions/revoke-others"),

  mfaStatus: () => get<{ enabled: boolean; recovery_codes_remaining: number }>("/auth/mfa"),
  mfaEnroll: (password?: string) =>
    post<{ secret: string; provisioning_uri: string }>("/auth/mfa/enroll", presence(password)),
  mfaConfirm: (code: string) => post<{ recovery_codes: string[] }>("/auth/mfa/confirm", { code }),
  mfaDisable: (password?: string) => del("/auth/mfa", presence(password)),

  passkeys: () => get<T.Passkey[]>("/auth/passkeys"),
  deletePasskey: (id: string) => del(`/auth/passkeys/${enc(id)}`),

  providers: () => get<{ providers: string[] }>("/auth/oauth/providers"),
  linkedAccounts: () => get<T.LinkedAccount[]>("/auth/oauth/accounts"),
  unlink: (provider: string) => del(`/auth/oauth/accounts/${enc(provider)}`),

  users: () => get<T.AdminUser[]>("/admin/users"),
  roles: () => get<string[]>("/admin/roles"),
  setActive: (id: string, is_active: boolean) =>
    request<void>("PATCH", `/admin/users/${enc(id)}`, { body: { is_active } }),
  assignRole: (user_id: string, role: string) => post("/auth/admin/assign-role", { user_id, role }),
  removeRole: (user_id: string, role: string) => post("/auth/admin/remove-role", { user_id, role }),
  permissions: (role: string) => get<string[]>(`/auth/admin/role-permissions/${enc(role)}`),
  assignPermission: (role: string, permission: string) =>
    post("/auth/admin/assign-permission", { role, permission }),
  removePermission: (role: string, permission: string) =>
    post("/auth/admin/remove-permission", { role, permission }),

  tryAccess: (rule: string) => get<{ detail: string }>(`/access/${rule}`),
  tokenClaims: () => get<Record<string, unknown>>("/access/token"),

  articles: () => get<T.Article[]>("/articles"),
  articlePermissions: () => get<string[]>("/articles/permissions"),
  writeArticle: (title: string, body: string) => post("/articles", { title, body }),
  editArticle: (id: string, title: string, body: string) =>
    request<void>("PUT", `/articles/${enc(id)}`, { body: { title, body } }),
  publishArticle: (id: string, published: boolean) =>
    request<void>("PATCH", `/articles/${enc(id)}`, { body: { published } }),
  deleteArticle: (id: string) => del(`/articles/${enc(id)}`),

  // Not shown in the request panel: mail holds working sign-in links.
  inbox: () => request<T.Mail[]>("GET", "/demo/inbox", { record: false }),
  approveDemo: (body: {
    email: string;
    email_verified: boolean;
    state: string;
    redirect_uri: string;
  }) => submit<{ redirect_to: string }>("/demo/provider/approve", body),
};

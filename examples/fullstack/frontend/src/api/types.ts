export interface User {
  id: string;
  email: string;
  display_name: string;
  is_verified: boolean;
  is_superuser: boolean;
  roles: string[];
}

export interface AdminUser extends User {
  is_active: boolean;
  created_at: string;
}

export interface Meta {
  demo: {
    accounts: { email: string; summary: string }[];
    password: string;
    mail_ui_url: string | null;
  } | null;
}

export interface SessionInfo {
  family_id: string;
  ip_address: string | null;
  user_agent: string | null;
  last_used_at: string;
  current: boolean;
}

export interface Passkey {
  id: string;
  device_name: string;
  created_at: string | null;
  last_used_at: string | null;
}

export interface LinkedAccount {
  provider: string;
  provider_email: string | null;
}

export interface Mail {
  to: string;
  subject: string;
  text: string;
  link: string;
  sent_at: string;
}

export interface Article {
  id: string;
  title: string;
  body: string;
  published: boolean;
  author: string;
  created_at: string;
  can_edit: boolean;
}

export interface OAuthStart {
  authorization_url: string;
  binding: string;
}

export type SignInResult = { user: User } | { mfa_token: string };

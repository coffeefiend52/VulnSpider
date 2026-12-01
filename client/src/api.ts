import type { SessionResponse } from './types';

// Without VITE_API_URL every request would go to "undefined/...".
export const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';

/** Fired on window whenever the server answers 401, so the app can show the sign-in screen. */
export const UNAUTHORIZED_EVENT = 'api:unauthorized';

/**
 * fetch() against the API, sending the session cookie.
 *
 * The cookie is HttpOnly, so script here never sees the session token; the browser
 * attaches it because the client and API share a hostname (only the port
 * differs, which still counts as same-site for SameSite=Strict).
 */
export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetch(`${API_URL}${path}`, { ...init, credentials: 'include' });
  if (response.status === 401) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  return response;
}

/**
 * The server's "error" as text. It is either a message, or per-field messages
 * from request validation, e.g. { model: ["Model 'x' isn't installed..."] }.
 */
export function describeApiError(error: unknown, fallback: string): string {
  if (typeof error === 'string' && error) return error;
  if (error && typeof error === 'object') {
    const messages = Object.values(error as Record<string, unknown>).flatMap((value) =>
      Array.isArray(value) ? value.map(String) : [String(value)],
    );
    if (messages.length > 0) return messages.join(' ');
  }
  return fallback;
}

/** The signed-in username, or null if the browser holds no valid session. */
export async function checkSession(): Promise<null | string> {
  const response = await fetch(`${API_URL}/auth/session`, { credentials: 'include' });
  if (!response.ok) return null;
  return ((await response.json()) as SessionResponse).username;
}

/** Thrown by login/register with the server's message, ready to show to the user. */
export class AuthError extends Error {
  /** Per-field messages from a 400/409, e.g. { password: ['Shorter than minimum length 8.'] } */
  fieldErrors: Record<string, string[]>;

  constructor(message: string, fieldErrors: Record<string, string[]> = {}) {
    super(message);
    this.fieldErrors = fieldErrors;
  }
}

async function postCredentials(path: string, username: string, password: string) {
  const response = await fetch(`${API_URL}${path}`, {
    body: JSON.stringify({ password, username }),
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    method: 'POST',
  });
  const data = (await response.json().catch(() => ({}))) as {
    error?: Record<string, string[]> | string;
    username?: string;
  };
  if (response.ok && data.username) return data.username;
  if (typeof data.error === 'string') throw new AuthError(data.error);
  if (data.error) throw new AuthError('Please fix the highlighted fields.', data.error);
  throw new AuthError(`Request failed (${response.status})`);
}

/** Sign in; resolves to the username as registered. */
export function login(username: string, password: string): Promise<string> {
  return postCredentials('/auth/login', username, password);
}

/** Create an account and sign in to it; resolves to the username. */
export function register(username: string, password: string): Promise<string> {
  return postCredentials('/auth/register', username, password);
}

export async function logout(): Promise<void> {
  await fetch(`${API_URL}/auth/logout`, { credentials: 'include', method: 'POST' });
}

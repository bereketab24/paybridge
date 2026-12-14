// Single entry point for every call to the PayBridge API.
// SR-04: the session cookie is HttpOnly and never touched here; state-changing requests carry the
// CSRF token that Spring Security exposes in the XSRF-TOKEN cookie.

const CSRF_COOKIE = "XSRF-TOKEN";
const CSRF_HEADER = "X-XSRF-TOKEN";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** An RFC 9457 problem response from the API. */
export class ApiError extends Error {
  readonly status: number;
  readonly type: string;
  readonly detail: string;

  constructor(status: number, type: string, detail: string) {
    super(detail || `Request failed with status ${status}`);
    this.status = status;
    this.type = type;
    this.detail = detail;
  }

  get stepUpRequired(): boolean {
    return this.status === 401 && this.type.endsWith("step-up-required");
  }
}

function readCookie(name: string): string | undefined {
  const prefix = `${name}=`;
  const match = document.cookie.split("; ").find((c) => c.startsWith(prefix));
  return match ? decodeURIComponent(match.slice(prefix.length)) : undefined;
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  if (!SAFE_METHODS.has(method)) {
    const token = readCookie(CSRF_COOKIE);
    if (token) {
      headers.set(CSRF_HEADER, token);
    }
  }

  const response = await fetch(path, { ...init, method, headers, credentials: "same-origin" });
  if (!response.ok) {
    let type = "about:blank";
    let detail = "";
    try {
      const problem = (await response.json()) as { type?: string; detail?: string; title?: string };
      type = problem.type ?? type;
      detail = problem.detail ?? problem.title ?? "";
    } catch {
      // Not a problem document; the status alone is enough.
    }
    throw new ApiError(response.status, type, detail);
  }
  if (response.status === 204 || response.headers.get("Content-Length") === "0") {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const api = {
  get: <T,>(path: string) => apiFetch<T>(path),
  post: <T,>(path: string, body: unknown = {}, headers: Record<string, string> = {}) =>
    apiFetch<T>(path, { method: "POST", body: JSON.stringify(body), headers }),
  put: <T,>(path: string, body: unknown) => apiFetch<T>(path, { method: "PUT", body: JSON.stringify(body) }),
  del: <T,>(path: string) => apiFetch<T>(path, { method: "DELETE" }),
};

/** Fetches the CSRF cookie once at start-up; Spring Security issues it lazily. */
export function primeCsrf(): Promise<unknown> {
  return apiFetch("/api/auth/csrf");
}

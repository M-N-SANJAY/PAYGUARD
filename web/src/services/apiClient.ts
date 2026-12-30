import type { ApiErrorBody } from '../types/api';

export type ApiErrorKind =
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'NOT_IMPLEMENTED'
  | 'CONFLICT'
  | 'VALIDATION'
  | 'RATE_LIMITED'
  | 'NETWORK_ERROR'
  | 'SERVER_ERROR'
  | 'INVALID_RESPONSE';

export class ApiClientError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number;
  readonly code: string;

  constructor(kind: ApiErrorKind, status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiClientError';
    this.kind = kind;
    this.status = status;
    this.code = code;
  }
}

const SESSION_KEY = 'payguard_session_token';
let memoryToken: string | null = null;
let onUnauthorized: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  onUnauthorized = fn;
}

export function getSessionToken(): string | null {
  if (memoryToken) return memoryToken;
  try {
    const stored = window.sessionStorage.getItem(SESSION_KEY);
    if (stored) {
      memoryToken = stored;
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted browsers
  }
  return null;
}

export function setSessionToken(token: string | null): void {
  memoryToken = token;
  try {
    if (token) {
      window.sessionStorage.setItem(SESSION_KEY, token);
    } else {
      window.sessionStorage.removeItem(SESSION_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

function classifyStatus(status: number): ApiErrorKind {
  if (status === 400) return 'VALIDATION';
  if (status === 401) return 'UNAUTHORIZED';
  if (status === 403) return 'FORBIDDEN';
  if (status === 404) return 'NOT_FOUND';
  if (status === 409) return 'CONFLICT';
  if (status === 429) return 'RATE_LIMITED';
  if (status === 501) return 'NOT_IMPLEMENTED';
  return 'SERVER_ERROR';
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH';
    body?: unknown;
    auth?: boolean;
    signal?: AbortSignal;
  } = {},
): Promise<T> {
  // Defense-in-depth: consumer UI must never call admin-only endpoints directly.
  // Only the strictly consumer-scoped read-only GET /v1/merchants list is permitted.
  const method = options.method ?? 'GET';
  const isConsumerMerchantList = method === 'GET' && path === '/v1/merchants';
  if (
    path.startsWith('/v1/audit') ||
    path.startsWith('/v1/arena') ||
    path === '/v1/agents/register' ||
    (path.startsWith('/v1/merchants') && !isConsumerMerchantList)
  ) {
    throw new ApiClientError(
      'FORBIDDEN',
      403,
      'ADMIN_ENDPOINT_DISALLOWED',
      'Consumer UI is not permitted to call administrative gateway endpoints.',
    );
  }

  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.auth !== false) {
    const token = getSessionToken();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
  }

  let response: Response;
  try {
    response = await fetch(path, {
      method: options.method ?? 'GET',
      headers,
      credentials: 'omit', // Cookie-less architecture
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to reach PAYGUARD gateway.';
    throw new ApiClientError('NETWORK_ERROR', 0, 'NETWORK_ERROR', msg);
  }

  const contentType = response.headers.get('content-type') ?? '';
  if (!response.ok) {
    let errCode = `HTTP_${response.status}`;
    let errMsg = response.statusText || 'Request failed.';
    if (contentType.includes('application/json')) {
      try {
        const parsed = (await response.json()) as Partial<ApiErrorBody>;
        if (parsed.error_code) errCode = parsed.error_code;
        if (parsed.message) errMsg = parsed.message;
      } catch {
        // Keep HTTP fallback
      }
    }
    const kind = classifyStatus(response.status);
    if (kind === 'UNAUTHORIZED' && options.auth !== false && onUnauthorized) {
      onUnauthorized();
    }
    throw new ApiClientError(kind, response.status, errCode, errMsg);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  if (!contentType.includes('application/json')) {
    throw new ApiClientError(
      'INVALID_RESPONSE',
      response.status,
      'INVALID_CONTENT_TYPE',
      'Gateway returned an unexpected non-JSON response.',
    );
  }
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiClientError(
      'INVALID_RESPONSE',
      response.status,
      'INVALID_JSON',
      'Gateway returned malformed JSON.',
    );
  }
}

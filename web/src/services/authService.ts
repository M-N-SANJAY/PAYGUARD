import type {
  EnrollmentStatusResponse,
  SessionView,
  WebAuthnAddPasskeyResponse,
  WebAuthnBeginResponse,
  WebAuthnCredentialRecord,
  WebAuthnFinishResponse,
} from '../types/api';
import { apiRequest, setSessionToken } from './apiClient';

function base64UrlToUint8Array(base64url: string): Uint8Array {
  const padded = base64url.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(base64url.length / 4) * 4, '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function bufferToBase64Url(buf: ArrayBuffer | null): string | undefined {
  if (!buf) return undefined;
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const ab = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(ab).set(bytes);
  return ab;
}

export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined' && !!navigator.credentials;
}

async function createPasskeyCredential(options: Record<string, unknown>) {
  const rawOpts = (options as { publicKey?: Record<string, unknown> }).publicKey ?? options;
  const challenge = String(rawOpts.challenge ?? '');
  const userObj = (rawOpts.user as Record<string, unknown>) ?? {};
  const exclude = Array.isArray(rawOpts.excludeCredentials) ? rawOpts.excludeCredentials : [];

  const created = (await navigator.credentials.create({
    publicKey: {
      ...(rawOpts as unknown as PublicKeyCredentialCreationOptions),
      challenge: toArrayBuffer(base64UrlToUint8Array(challenge)),
      user: {
        ...(userObj as unknown as PublicKeyCredentialUserEntity),
        id: toArrayBuffer(base64UrlToUint8Array(String(userObj.id ?? ''))),
      },
      excludeCredentials: exclude.map((item: { id: string; type: PublicKeyCredentialType }) => ({
        ...item,
        id: toArrayBuffer(base64UrlToUint8Array(item.id)),
      })),
    },
  })) as PublicKeyCredential | null;

  if (!created) {
    throw new Error('Passkey registration was cancelled.');
  }
  const att = created.response as AuthenticatorAttestationResponse;
  return {
    id: created.id,
    rawId: bufferToBase64Url(created.rawId),
    type: created.type,
    response: {
      attestationObject: bufferToBase64Url(att.attestationObject),
      clientDataJSON: bufferToBase64Url(att.clientDataJSON),
    },
  };
}

export const authService = {
  async getEnrollmentStatus(): Promise<EnrollmentStatusResponse> {
    return apiRequest<EnrollmentStatusResponse>('/v1/auth/enrollment/status', { auth: false });
  },

  async getSession(): Promise<SessionView> {
    return apiRequest<SessionView>('/v1/auth/session');
  },

  async rotateSession(): Promise<{ session: SessionView; session_token: string }> {
    const res = await apiRequest<{ session: SessionView; session_token: string; auth_scheme: string }>(
      '/v1/auth/session/rotate',
      { method: 'POST', body: {} },
    );
    setSessionToken(res.session_token);
    return res;
  },

  async logout(): Promise<void> {
    try {
      await apiRequest('/v1/auth/session/logout', { method: 'POST', body: {} });
    } finally {
      setSessionToken(null);
    }
  },

  async listCredentials(): Promise<WebAuthnCredentialRecord[]> {
    const res = await apiRequest<{ credentials: WebAuthnCredentialRecord[] }>('/v1/auth/webauthn/credentials');
    return res.credentials ?? [];
  },

  async revokeCredential(credentialId: string, reason = 'Revoked by user'): Promise<WebAuthnCredentialRecord> {
    return apiRequest<WebAuthnCredentialRecord>(
      `/v1/auth/webauthn/credentials/${encodeURIComponent(credentialId)}/revoke`,
      { method: 'POST', body: { reason } },
    );
  },

  async registerPasskey(username: string, displayName: string): Promise<WebAuthnFinishResponse> {
    if (!isWebAuthnSupported()) {
      throw new Error('This browser does not support WebAuthn passkeys.');
    }
    const begin = await apiRequest<WebAuthnBeginResponse>('/v1/auth/webauthn/register/begin', {
      method: 'POST',
      auth: false,
      body: { username: username.trim(), display_name: displayName.trim() },
    });
    const credentialPayload = await createPasskeyCredential(begin.options);
    const finish = await apiRequest<WebAuthnFinishResponse>('/v1/auth/webauthn/register/finish', {
      method: 'POST',
      auth: false,
      body: { challenge_id: begin.challenge_id, credential: credentialPayload },
    });
    setSessionToken(finish.session_token);
    return finish;
  },

  async addPasskey(): Promise<WebAuthnAddPasskeyResponse> {
    if (!isWebAuthnSupported()) {
      throw new Error('This browser does not support WebAuthn passkeys.');
    }
    const begin = await apiRequest<WebAuthnBeginResponse>('/v1/auth/webauthn/register/begin', {
      method: 'POST',
      auth: true,
      body: {},
    });
    const credentialPayload = await createPasskeyCredential(begin.options);
    return apiRequest<WebAuthnAddPasskeyResponse>('/v1/auth/webauthn/register/finish', {
      method: 'POST',
      auth: true,
      body: { challenge_id: begin.challenge_id, credential: credentialPayload },
    });
  },

  async loginWithPasskey(username: string): Promise<WebAuthnFinishResponse> {
    if (!isWebAuthnSupported()) {
      throw new Error('This browser does not support WebAuthn passkeys.');
    }
    const begin = await apiRequest<WebAuthnBeginResponse>('/v1/auth/webauthn/login/begin', {
      method: 'POST',
      auth: false,
      body: { username: username.trim() },
    });
    const rawOpts = (begin.options as { publicKey?: Record<string, unknown> }).publicKey ?? begin.options;
    const challenge = String(rawOpts.challenge ?? '');
    const allow = Array.isArray(rawOpts.allowCredentials) ? rawOpts.allowCredentials : [];

    const assertion = (await navigator.credentials.get({
      publicKey: {
        ...(rawOpts as unknown as PublicKeyCredentialRequestOptions),
        challenge: toArrayBuffer(base64UrlToUint8Array(challenge)),
        allowCredentials: allow.map((item: { id: string; type: PublicKeyCredentialType }) => ({
          ...item,
          id: toArrayBuffer(base64UrlToUint8Array(item.id)),
        })),
      },
    })) as PublicKeyCredential | null;

    if (!assertion) {
      throw new Error('Passkey sign-in was cancelled.');
    }
    const resp = assertion.response as AuthenticatorAssertionResponse;
    const credentialPayload = {
      id: assertion.id,
      rawId: bufferToBase64Url(assertion.rawId),
      type: assertion.type,
      response: {
        authenticatorData: bufferToBase64Url(resp.authenticatorData),
        clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
        signature: bufferToBase64Url(resp.signature),
        userHandle: bufferToBase64Url(resp.userHandle),
      },
    };
    const finish = await apiRequest<WebAuthnFinishResponse>('/v1/auth/webauthn/login/finish', {
      method: 'POST',
      auth: false,
      body: { challenge_id: begin.challenge_id, credential: credentialPayload },
    });
    setSessionToken(finish.session_token);
    return finish;
  },
};

import type {
  CapabilityGrantView,
  ConsumerAgentView,
  ConsumerMerchantView,
  GatewayHealth,
  PaymentAttemptView,
  RiskHealth,
} from '../types/api';
import { apiRequest, getSessionToken } from './apiClient';

export interface PaymentStreamCallbacks {
  onConnected?: () => void;
  onPaymentUpdated: (attempt: PaymentAttemptView) => void;
  onSessionExpired?: () => void;
}

export type PaymentStreamOutcome = 'closed' | 'unauthorized' | 'unsupported';

export const paymentService = {
  async listPayments(status?: string, limit = 100): Promise<PaymentAttemptView[]> {
    const params = new URLSearchParams();
    if (status && status !== 'all') params.set('status', status);
    if (limit > 0) params.set('limit', String(limit));
    const qs = params.toString();
    const res = await apiRequest<{ payments: PaymentAttemptView[] }>(
      qs ? `/v1/payments?${qs}` : '/v1/payments',
    );
    return res.payments ?? [];
  },

  async getPaymentAttempt(txId: string): Promise<PaymentAttemptView> {
    return apiRequest<PaymentAttemptView>(`/v1/payments/${encodeURIComponent(txId.trim())}`);
  },

  async cancelPayment(
    txId: string,
    reason = 'Cancelled by user during step-up review',
  ): Promise<PaymentAttemptView> {
    return apiRequest<PaymentAttemptView>(
      `/v1/payments/${encodeURIComponent(txId.trim())}/cancel`,
      { method: 'POST', body: { reason } },
    );
  },

  async listMerchants(): Promise<ConsumerMerchantView[]> {
    const res = await apiRequest<{ merchants: ConsumerMerchantView[] }>('/v1/merchants');
    return res.merchants ?? [];
  },

  async listAgents(): Promise<ConsumerAgentView[]> {
    const res = await apiRequest<{ agents: ConsumerAgentView[] }>('/v1/agents');
    return res.agents ?? [];
  },

  async reconcilePayment(txId: string): Promise<{ tx_id: string; state: string }> {
    return apiRequest<{ tx_id: string; state: string }>(
      `/v1/payments/${encodeURIComponent(txId.trim())}/reconcile`,
      { method: 'POST', body: {} },
    );
  },

  /** Owner-authorized capability revocation (allowed by backend requireAdminOrMissionOwner). */
  async revokeAssistantCapability(
    agentId: string,
    missionId: string,
    reason = 'Revoked by user from KYNEX consumer UI',
  ): Promise<CapabilityGrantView> {
    return apiRequest<CapabilityGrantView>(
      `/v1/agents/${encodeURIComponent(agentId)}/capabilities/revoke`,
      {
        method: 'POST',
        body: {
          mission_id: missionId,
          scope: 'payments:create',
          reason,
        },
      },
    );
  },

  /** Owner-authorized capability grant (allowed by backend requireAdminOrMissionOwner). */
  async grantAssistantCapability(
    agentId: string,
    missionId: string,
    expiresInSeconds = 86400,
  ): Promise<CapabilityGrantView> {
    return apiRequest<CapabilityGrantView>(
      `/v1/agents/${encodeURIComponent(agentId)}/capabilities/grant`,
      {
        method: 'POST',
        body: {
          mission_id: missionId,
          scope: 'payments:create',
          expires_in_seconds: expiresInSeconds,
        },
      },
    );
  },

  async getGatewayHealth(): Promise<GatewayHealth> {
    return apiRequest<GatewayHealth>('/healthz', { auth: false });
  },

  async getRiskHealth(): Promise<RiskHealth> {
    return apiRequest<RiskHealth>('/v1/risk/health', { auth: false });
  },

  /**
   * Opens an authenticated, cookie-less SSE stream (Authorization: Bearer header only)
   * against GET /v1/payments/stream. Returns 'unsupported' when the server or mock does
   * not expose text/event-stream so callers can fall back to polling cleanly.
   */
  async streamPayments(
    callbacks: PaymentStreamCallbacks,
    signal: AbortSignal,
  ): Promise<PaymentStreamOutcome> {
    const token = getSessionToken();
    if (!token) {
      return 'unauthorized';
    }
    const response = await fetch('/v1/payments/stream', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'text/event-stream',
      },
      credentials: 'omit',
      signal,
    });
    if (response.status === 401 || response.status === 403) {
      return 'unauthorized';
    }
    if (!response.ok) {
      const ct = (response.headers.get('content-type') ?? '').toLowerCase();
      if (!ct.includes('text/event-stream')) {
        return 'unsupported';
      }
      throw new Error(`Payment stream error (HTTP ${response.status})`);
    }
    const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
    if (!contentType.includes('text/event-stream') || !response.body) {
      return 'unsupported';
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    const processBlock = (block: string): boolean => {
      const lines = block.split(/\r?\n/);
      let eventName = 'message';
      const dataLines: string[] = [];
      for (const rawLine of lines) {
        if (!rawLine || rawLine.startsWith(':')) continue;
        if (rawLine.startsWith('event:')) {
          eventName = rawLine.slice(6).trim();
        } else if (rawLine.startsWith('data:')) {
          dataLines.push(rawLine.slice(5).trimStart());
        }
      }
      if (dataLines.length === 0) return false;
      const dataStr = dataLines.join('\n');
      if (eventName === 'connected') {
        callbacks.onConnected?.();
      } else if (eventName === 'payment_updated') {
        try {
          const parsed = JSON.parse(dataStr) as PaymentAttemptView;
          if (parsed && typeof parsed.tx_id === 'string') {
            callbacks.onPaymentUpdated(parsed);
          }
        } catch {
          // Ignore malformed event payloads; periodic consistency poll reconciles state.
        }
      } else if (eventName === 'session_expired') {
        callbacks.onSessionExpired?.();
        return true;
      }
      return false;
    };

    try {
      while (!signal.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let sepIdx = buffer.search(/\r?\n\r?\n/);
        while (sepIdx >= 0) {
          const sepMatch = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
          const sepLen = sepMatch ? sepMatch[0].length : 2;
          const block = buffer.slice(0, sepIdx);
          buffer = buffer.slice(sepIdx + sepLen);
          if (processBlock(block)) {
            return 'unauthorized';
          }
          sepIdx = buffer.search(/\r?\n\r?\n/);
        }
      }
      return 'closed';
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // Ignore already-released stream
      }
    }
  },
};

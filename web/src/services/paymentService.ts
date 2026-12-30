import type {
  CapabilityGrantView,
  ConsumerAgentView,
  ConsumerMerchantView,
  GatewayHealth,
  PaymentAttemptView,
  RiskHealth,
} from '../types/api';
import { apiRequest } from './apiClient';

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
    reason = 'Revoked by user from PAYGUARD consumer UI',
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
};

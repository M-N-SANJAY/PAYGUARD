import type {
  CapabilityGrantView,
  GatewayHealth,
  PaymentAttemptView,
  RiskHealth,
} from '../types/api';
import { apiRequest } from './apiClient';

export const paymentService = {
  async getPaymentAttempt(txId: string): Promise<PaymentAttemptView> {
    return apiRequest<PaymentAttemptView>(`/v1/payments/${encodeURIComponent(txId.trim())}`);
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

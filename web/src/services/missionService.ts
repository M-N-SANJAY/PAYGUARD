import type {
  ApproveMissionPayload,
  ApprovalView,
  CreateMissionPayload,
  CreateTxApprovalPayload,
  MissionView,
  ModifyMissionPayload,
} from '../types/api';
import { apiRequest } from './apiClient';

export const missionService = {
  async listMissions(): Promise<MissionView[]> {
    const res = await apiRequest<{ missions: MissionView[] }>('/v1/missions');
    return res.missions ?? [];
  },

  async getMission(missionId: string): Promise<MissionView> {
    return apiRequest<MissionView>(`/v1/missions/${encodeURIComponent(missionId)}`);
  },

  async createMission(payload: CreateMissionPayload): Promise<MissionView> {
    return apiRequest<MissionView>('/v1/missions', { method: 'POST', body: payload });
  },

  async modifyMission(missionId: string, payload: ModifyMissionPayload): Promise<MissionView> {
    return apiRequest<MissionView>(`/v1/missions/${encodeURIComponent(missionId)}`, {
      method: 'PATCH',
      body: payload,
    });
  },

  async approveMission(missionId: string, payload: ApproveMissionPayload): Promise<MissionView> {
    return apiRequest<MissionView>(`/v1/missions/${encodeURIComponent(missionId)}/approve`, {
      method: 'POST',
      body: payload,
    });
  },

  async pauseMission(missionId: string): Promise<MissionView> {
    return apiRequest<MissionView>(`/v1/missions/${encodeURIComponent(missionId)}/pause`, {
      method: 'POST',
      body: {},
    });
  },

  async resumeMission(missionId: string): Promise<MissionView> {
    return apiRequest<MissionView>(`/v1/missions/${encodeURIComponent(missionId)}/resume`, {
      method: 'POST',
      body: {},
    });
  },

  async revokeMission(missionId: string): Promise<MissionView> {
    return apiRequest<MissionView>(`/v1/missions/${encodeURIComponent(missionId)}/revoke`, {
      method: 'POST',
      body: {},
    });
  },

  /** Submits a single-use approval bound to the exact tx_id, checkout_hash, merchant, payee, and amount_paise. */
  async createTxApproval(missionId: string, payload: CreateTxApprovalPayload): Promise<ApprovalView> {
    return apiRequest<ApprovalView>(`/v1/missions/${encodeURIComponent(missionId)}/approvals`, {
      method: 'POST',
      body: payload,
    });
  },
};

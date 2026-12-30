import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  FIXTURE_ACTIVITY,
  FIXTURE_ASSISTANTS,
  FIXTURE_MERCHANTS,
  FIXTURE_MISSIONS,
} from '../fixtures/devFixtures';
import { ApiClientError, getSessionToken, setSessionToken, setUnauthorizedHandler } from '../services/apiClient';
import { authService } from '../services/authService';
import { missionService } from '../services/missionService';
import { paymentService } from '../services/paymentService';
import { mapPaymentAttemptToActivity } from '../utils/format';
import type {
  ConsumerAgentView,
  ConsumerMerchantView,
  GatewayHealth,
  MissionView,
  RiskHealth,
  SessionView,
  UserSummary,
} from '../types/api';
import type { ActivityRecord, AppMode, AssistantSummary, TrustedMerchantSummary } from '../types/domain';

const MODE_KEY = 'payguard_ui_mode';

function readInitialMode(): AppMode {
  try {
    const saved = window.sessionStorage.getItem(MODE_KEY);
    if (saved === 'live' || saved === 'dev_preview') return saved;
  } catch {
    // Ignore storage errors
  }
  return getSessionToken() ? 'live' : 'dev_preview';
}

export interface AppContextValue {
  mode: AppMode;
  setMode: (mode: AppMode) => void;
  session: SessionView | null;
  user: UserSummary | null;
  isAuthenticated: boolean;
  sessionExpiredMessage: string | null;
  clearSessionExpiredMessage: () => void;
  setAuthenticatedSession: (user: UserSummary, session: SessionView, token: string) => void;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;

  missions: MissionView[];
  missionsLoading: boolean;
  missionsError: string | null;
  refreshMissions: () => Promise<void>;
  upsertMission: (mission: MissionView) => void;

  assistants: AssistantSummary[];
  refreshAssistants: () => Promise<void>;
  revokeAssistantLocal: (agentId: string, missionId?: string) => void;

  merchants: TrustedMerchantSummary[];
  refreshMerchants: () => Promise<void>;

  activity: ActivityRecord[];
  refreshActivity: () => Promise<void>;
  updateActivityRecord: (txId: string, updater: (prev: ActivityRecord) => ActivityRecord) => void;
  addLookedUpActivity: (record: ActivityRecord) => void;

  pendingDecisions: ActivityRecord[];
  blockedEvents: ActivityRecord[];

  gatewayHealth: GatewayHealth | null;
  riskHealth: RiskHealth | null;
  refreshHealth: () => Promise<void>;
}

const AppContext = createContext<AppContextValue | null>(null);

export const AppProvider: React.FC<{ children: React.ReactNode; initialMode?: AppMode }> = ({
  children,
  initialMode,
}) => {
  const [mode, setModeState] = useState<AppMode>(initialMode ?? readInitialMode);
  const [session, setSession] = useState<SessionView | null>(null);
  const [user, setUser] = useState<UserSummary | null>(null);
  const [sessionExpiredMessage, setSessionExpiredMessage] = useState<string | null>(null);

  const [liveMissions, setLiveMissions] = useState<MissionView[]>([]);
  const [fixtureMissions, setFixtureMissions] = useState<MissionView[]>(FIXTURE_MISSIONS);
  const [missionsLoading, setMissionsLoading] = useState(false);
  const [missionsError, setMissionsError] = useState<string | null>(null);

  const [fixtureAssistants, setFixtureAssistants] = useState<AssistantSummary[]>(FIXTURE_ASSISTANTS);
  const [liveAgents, setLiveAgents] = useState<ConsumerAgentView[] | null>(null);
  const [liveMerchants, setLiveMerchants] = useState<ConsumerMerchantView[]>([]);
  const [fixtureActivity, setFixtureActivity] = useState<ActivityRecord[]>(FIXTURE_ACTIVITY);
  const [liveActivityCache, setLiveActivityCache] = useState<ActivityRecord[]>([]);
  const [revokedLiveAgents, setRevokedLiveAgents] = useState<Set<string>>(new Set());

  const [gatewayHealth, setGatewayHealth] = useState<GatewayHealth | null>(null);
  const [riskHealth, setRiskHealth] = useState<RiskHealth | null>(null);

  const setMode = useCallback((next: AppMode) => {
    setModeState(next);
    try {
      window.sessionStorage.setItem(MODE_KEY, next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setSessionToken(null);
      setSession(null);
      setUser(null);
      setSessionExpiredMessage('Your session has expired. Sign in with your passkey to continue.');
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const refreshHealth = useCallback(async () => {
    try {
      const [gh, rh] = await Promise.allSettled([
        paymentService.getGatewayHealth(),
        paymentService.getRiskHealth(),
      ]);
      if (gh.status === 'fulfilled') setGatewayHealth(gh.value);
      else setGatewayHealth(null);
      if (rh.status === 'fulfilled') setRiskHealth(rh.value);
      else setRiskHealth(null);
    } catch {
      setGatewayHealth(null);
      setRiskHealth(null);
    }
  }, []);

  const refreshSession = useCallback(async () => {
    if (!getSessionToken()) {
      setSession(null);
      setUser(null);
      return;
    }
    try {
      const s = await authService.getSession();
      setSession(s);
      if (s.username) {
        setUser({
          id: s.user_id,
          username: s.username,
          display_name: s.display_name || s.username,
        });
      }
    } catch (err) {
      if (err instanceof ApiClientError && err.kind === 'UNAUTHORIZED') {
        setSession(null);
        setUser(null);
      }
    }
  }, []);

  const refreshMissions = useCallback(async () => {
    if (mode !== 'live') {
      setMissionsError(null);
      return;
    }
    if (!getSessionToken()) {
      setLiveMissions([]);
      setMissionsError('Sign in with a passkey to load your live Missions.');
      return;
    }
    setMissionsLoading(true);
    setMissionsError(null);
    try {
      const list = await missionService.listMissions();
      setLiveMissions(list);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not load Missions from gateway.';
      setMissionsError(msg);
    } finally {
      setMissionsLoading(false);
    }
  }, [mode]);

  const refreshActivity = useCallback(async () => {
    if (mode !== 'live' || !getSessionToken()) {
      return;
    }
    try {
      const list = await paymentService.listPayments();
      setLiveActivityCache(list.map(mapPaymentAttemptToActivity));
    } catch {
      // Keep existing cache if endpoint is unavailable (e.g. in-memory fallback gateway)
    }
  }, [mode]);

  const refreshMerchants = useCallback(async () => {
    if (mode !== 'live' || !getSessionToken()) {
      return;
    }
    try {
      const list = await paymentService.listMerchants();
      setLiveMerchants(list);
    } catch {
      setLiveMerchants([]);
    }
  }, [mode]);

  const refreshAssistants = useCallback(async () => {
    if (mode !== 'live' || !getSessionToken()) {
      return;
    }
    try {
      const list = await paymentService.listAgents();
      setLiveAgents(list);
    } catch {
      setLiveAgents(null);
    }
  }, [mode]);

  useEffect(() => {
    if (mode === 'live') {
      void refreshSession();
      void refreshMissions();
      void refreshActivity();
      void refreshMerchants();
      void refreshAssistants();
      void refreshHealth();
    }
  }, [mode, refreshSession, refreshMissions, refreshActivity, refreshMerchants, refreshAssistants, refreshHealth]);

  const setAuthenticatedSession = useCallback(
    (nextUser: UserSummary, nextSession: SessionView, token: string) => {
      setSessionToken(token);
      setUser(nextUser);
      setSession(nextSession);
      setSessionExpiredMessage(null);
      setMode('live');
    },
    [setMode],
  );

  const logout = useCallback(async () => {
    if (getSessionToken()) {
      try {
        await authService.logout();
      } catch {
        // Clear local state regardless of remote error
      }
    }
    setSessionToken(null);
    setSession(null);
    setUser(null);
    setLiveMissions([]);
    setLiveAgents(null);
    setLiveMerchants([]);
    setLiveActivityCache([]);
  }, []);

  const missions = mode === 'live' ? liveMissions : fixtureMissions;

  const upsertMission = useCallback(
    (updated: MissionView) => {
      if (mode === 'live') {
        setLiveMissions((prev) => {
          const exists = prev.some((m) => m.mission_id === updated.mission_id);
          return exists
            ? prev.map((m) => (m.mission_id === updated.mission_id ? updated : m))
            : [updated, ...prev];
        });
      } else {
        setFixtureMissions((prev) => {
          const exists = prev.some((m) => m.mission_id === updated.mission_id);
          return exists
            ? prev.map((m) => (m.mission_id === updated.mission_id ? updated : m))
            : [updated, ...prev];
        });
      }
    },
    [mode],
  );

  const mappedLiveAssistants = useMemo<AssistantSummary[]>(() => {
    if (liveAgents !== null) {
      return liveAgents.map((a) => ({
        agent_id: a.agent_id,
        display_name: a.display_name || a.agent_id,
        registration_status: a.registration_status === 'REGISTERED' ? 'REGISTERED' : 'UNREGISTERED',
        authority_status: revokedLiveAgents.has(a.agent_id)
          ? 'REVOKED'
          : a.authority_status === 'ACTIVE'
            ? 'ACTIVE'
            : a.authority_status === 'REVOKED'
              ? 'REVOKED'
              : 'NONE',
        associated_mission_ids: a.associated_mission_ids ?? [],
        associated_mission_names: a.associated_mission_names ?? [],
        last_activity_iso: a.last_activity_at,
        last_activity_summary:
          a.capability_grants?.length > 0
            ? `${a.capability_grants.filter((g) => !g.revoked).length} active grant(s) · ${a.capability_grants.length} total`
            : 'No payment capability granted for your Missions',
        is_fixture: false,
      }));
    }
    const byId = new Map<string, AssistantSummary>();
    for (const m of liveMissions) {
      const existing = byId.get(m.agent_id);
      const isRevoked = revokedLiveAgents.has(m.agent_id) || m.status === 'REVOKED';
      const isActive = m.status === 'ACTIVE' && m.approved && !revokedLiveAgents.has(m.agent_id);
      if (existing) {
        existing.associated_mission_ids.push(m.mission_id);
        existing.associated_mission_names.push(m.purpose);
        if (isActive) existing.authority_status = 'ACTIVE';
      } else {
        byId.set(m.agent_id, {
          agent_id: m.agent_id,
          display_name: m.agent_id,
          registration_status: 'REGISTERED',
          authority_status: isActive ? 'ACTIVE' : isRevoked ? 'REVOKED' : 'NONE',
          associated_mission_ids: [m.mission_id],
          associated_mission_names: [m.purpose],
          last_activity_iso: m.updated_at,
          last_activity_summary: `Mission: ${m.purpose} (${m.status})`,
          is_fixture: false,
        });
      }
    }
    return Array.from(byId.values());
  }, [liveAgents, liveMissions, revokedLiveAgents]);

  const assistants = mode === 'live' ? mappedLiveAssistants : fixtureAssistants;

  const revokeAssistantLocal = useCallback(
    (agentId: string, missionId?: string) => {
      if (mode === 'live') {
        setRevokedLiveAgents((prev) => new Set(prev).add(agentId));
        return;
      }
      setFixtureAssistants((prev) =>
        prev.map((a) =>
          a.agent_id === agentId
            ? {
                ...a,
                authority_status: 'REVOKED',
                last_activity_summary: missionId
                  ? `Payment authority revoked for mission ${missionId}`
                  : 'Payment authority revoked by you',
              }
            : a,
        ),
      );
    },
    [mode],
  );

  const mappedLiveMerchants = useMemo<TrustedMerchantSummary[]>(() => {
    return liveMerchants.map((m) => ({
      merchant_id: m.merchant_id,
      display_name: m.display_name || m.merchant_id,
      canonical_domain: m.canonical_domain,
      allowed_subdomains: m.allowed_subdomains ?? [],
      registered_payee_id: m.registered_payee_id,
      verification_status:
        m.status === 'REVOKED'
          ? 'REVOKED'
          : m.verification_status === 'VERIFIED'
            ? 'VERIFIED'
            : m.verification_status === 'FLAGGED_LOOKALIKE'
              ? 'UNTRUSTED'
              : 'PENDING',
      associated_mission_ids: m.associated_mission_ids ?? [],
      associated_mission_names: m.associated_mission_names ?? [],
      last_tx_iso: m.last_tx_at,
      is_fixture: false,
    }));
  }, [liveMerchants]);

  const merchants = mode === 'live' ? mappedLiveMerchants : FIXTURE_MERCHANTS;
  const activity = mode === 'live' ? liveActivityCache : fixtureActivity;

  const updateActivityRecord = useCallback(
    (txId: string, updater: (prev: ActivityRecord) => ActivityRecord) => {
      if (mode === 'live') {
        setLiveActivityCache((prev) => prev.map((r) => (r.tx_id === txId ? updater(r) : r)));
      } else {
        setFixtureActivity((prev) => prev.map((r) => (r.tx_id === txId ? updater(r) : r)));
      }
    },
    [mode],
  );

  const addLookedUpActivity = useCallback((record: ActivityRecord) => {
    setLiveActivityCache((prev) => {
      const filtered = prev.filter((r) => r.tx_id !== record.tx_id);
      return [record, ...filtered];
    });
  }, []);

  const pendingDecisions = useMemo(
    () => activity.filter((r) => r.outcome === 'awaiting' && r.decision === 'ASK_USER'),
    [activity],
  );

  const blockedEvents = useMemo(
    () => activity.filter((r) => r.outcome === 'blocked' || r.decision === 'BLOCK'),
    [activity],
  );

  const value: AppContextValue = {
    mode,
    setMode,
    session,
    user,
    isAuthenticated: !!session || (mode === 'live' && !!getSessionToken()),
    sessionExpiredMessage,
    clearSessionExpiredMessage: () => setSessionExpiredMessage(null),
    setAuthenticatedSession,
    logout,
    refreshSession,
    missions,
    missionsLoading,
    missionsError,
    refreshMissions,
    upsertMission,
    assistants,
    refreshAssistants,
    revokeAssistantLocal,
    merchants,
    refreshMerchants,
    activity,
    refreshActivity,
    updateActivityRecord,
    addLookedUpActivity,
    pendingDecisions,
    blockedEvents,
    gatewayHealth,
    riskHealth,
    refreshHealth,
  };

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
};

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}

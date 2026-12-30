import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { paymentService } from '../services/paymentService';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { EmptyState, ErrorBanner } from '../components/ui/Feedback';
import { formatShortTimeIST } from '../utils/format';
import type { AssistantSummary } from '../types/domain';

export const ConnectedAssistantsPage: React.FC = () => {
  const { assistants, mode, revokeAssistantLocal, refreshAssistants } = useApp();
  const [target, setTarget] = useState<AssistantSummary | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleRevoke = async () => {
    if (!target) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      if (mode === 'live') {
        const missionIds = target.associated_mission_ids;
        if (missionIds.length === 0) {
          throw new Error('No associated Mission found to revoke payment capability.');
        }
        let revokedCount = 0;
        let lastErr: unknown = null;
        for (const missionId of missionIds) {
          try {
            await paymentService.revokeAssistantCapability(target.agent_id, missionId);
            revokedCount += 1;
          } catch (err) {
            lastErr = err;
          }
        }
        if (revokedCount === 0 && lastErr) {
          throw lastErr;
        }
        revokeAssistantLocal(target.agent_id, missionIds[0]);
        await refreshAssistants();
      } else {
        revokeAssistantLocal(target.agent_id, target.associated_mission_ids[0]);
      }
      setNotice(`Payment authority revoked for ${target.display_name}.`);
      setTarget(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke assistant access.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-space-6">
      <PageHeader
        title="Connected assistants"
        description="A registered assistant has an identity in PAYGUARD, but can only initiate payments when it holds active payment authority for an approved Mission."
      />

      {error && <ErrorBanner message={error} />}
      {notice && <ErrorBanner tone="info" message={notice} />}

      {assistants.length === 0 ? (
        <EmptyState
          title="No connected assistants"
          description="Assistants appear here once assigned to one of your Missions."
          action={
            <Link to="/missions/new">
              <Button variant="primary">Create Mission</Button>
            </Link>
          }
        />
      ) : (
        <section className="bg-surface-container border border-outline-variant rounded-lg divide-y divide-outline-variant">
          {assistants.map((a) => (
            <article key={a.agent_id} className="p-space-6 flex flex-col lg:flex-row lg:items-center justify-between gap-space-6">
              <div className="flex-1 min-w-0 flex flex-col gap-space-2">
                <div className="flex flex-wrap items-center gap-space-3">
                  <h2 className="font-title text-title-lg text-on-surface">{a.display_name}</h2>
                  <span className="font-mono text-mono-sm text-on-surface-variant">{a.agent_id}</span>
                </div>

                <div className="flex flex-wrap items-center gap-space-2">
                  <StatusBadge tone="neutral">
                    Registration: {a.registration_status === 'REGISTERED' ? 'Registered' : 'Unregistered'}
                  </StatusBadge>
                  <StatusBadge
                    tone={
                      a.authority_status === 'ACTIVE'
                        ? 'teal'
                        : a.authority_status === 'REVOKED'
                          ? 'critical'
                          : 'neutral'
                    }
                  >
                    Payment authority:{' '}
                    {a.authority_status === 'ACTIVE'
                      ? 'Active'
                      : a.authority_status === 'REVOKED'
                        ? 'Revoked'
                        : 'None'}
                  </StatusBadge>
                </div>

                <p className="font-body text-body-sm text-on-surface-variant">
                  Mission: {a.associated_mission_names.join(', ') || 'None'}
                  {a.last_activity_iso ? ` · Last activity: ${formatShortTimeIST(a.last_activity_iso)}` : ''}
                </p>
                {a.last_activity_summary && (
                  <p className="font-body text-body-sm text-on-surface">{a.last_activity_summary}</p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-space-3 shrink-0">
                {a.associated_mission_ids[0] && (
                  <Link to={`/missions/${a.associated_mission_ids[0]}`}>
                    <Button variant="secondary" size="sm">View Mission</Button>
                  </Link>
                )}
                {a.authority_status === 'ACTIVE' && (
                  <Button variant="critical" size="sm" onClick={() => setTarget(a)}>
                    Revoke access
                  </Button>
                )}
              </div>
            </article>
          ))}
        </section>
      )}

      <ConfirmDialog
        open={!!target}
        title={target ? `Revoke payment authority for ${target.display_name}?` : 'Revoke access'}
        description="The assistant will remain registered, but its payments:create permission for the associated Mission will be revoked immediately."
        confirmLabel="Revoke access"
        busy={busy}
        onConfirm={() => void handleRevoke()}
        onCancel={() => setTarget(null)}
      />
    </div>
  );
};

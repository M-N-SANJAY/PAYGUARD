import React, { useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Plus, ChevronRight, ArrowLeft } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { missionService } from '../services/missionService';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { EmptyState, ErrorBanner, LoadingState } from '../components/ui/Feedback';
import {
  computeBudgetUsedPercent,
  computeRemainingPaise,
  formatBpsPercent,
  formatMinorAmount,
} from '../utils/money';
import { formatDateOnly } from '../utils/format';
import { cn } from '../utils/cn';
import type { MissionView } from '../types/api';

function missionStatusTone(status: string): 'teal' | 'warning' | 'critical' | 'neutral' {
  switch (status.toUpperCase()) {
    case 'ACTIVE':
      return 'teal';
    case 'DRAFT':
    case 'PAUSED':
      return 'warning';
    case 'REVOKED':
      return 'critical';
    default:
      return 'neutral';
  }
}

export const MissionsPage: React.FC = () => {
  const { missionId } = useParams<{ missionId?: string }>();
  const { missions, missionsLoading, missionsError, mode, upsertMission, assistants } = useApp();
  const [filter, setFilter] = useState<'all' | 'active' | 'ended'>('all');
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState<MissionView | null>(null);

  const selected = missionId ? missions.find((m) => m.mission_id === missionId) : undefined;

  const filtered = useMemo(() => {
    if (filter === 'active') return missions.filter((m) => m.status === 'ACTIVE' || m.status === 'PAUSED' || m.status === 'DRAFT');
    if (filter === 'ended') return missions.filter((m) => m.status === 'REVOKED' || m.status === 'EXPIRED');
    return missions;
  }, [missions, filter]);

  const handleLifecycle = async (m: MissionView, action: 'approve' | 'pause' | 'resume' | 'revoke') => {
    setActionError(null);
    setBusy(true);
    try {
      if (mode === 'live') {
        let updated: MissionView;
        if (action === 'approve') {
          updated = await missionService.approveMission(m.mission_id, {
            expected_version: m.current_version,
            expected_digest_hex: m.current_digest_hex,
          });
        } else if (action === 'pause') {
          updated = await missionService.pauseMission(m.mission_id);
        } else if (action === 'resume') {
          updated = await missionService.resumeMission(m.mission_id);
        } else {
          updated = await missionService.revokeMission(m.mission_id);
        }
        upsertMission(updated);
      } else {
        const nextStatus =
          action === 'approve' || action === 'resume'
            ? 'ACTIVE'
            : action === 'pause'
              ? 'PAUSED'
              : 'REVOKED';
        upsertMission({
          ...m,
          status: nextStatus,
          approved: action === 'approve' ? true : action === 'revoke' ? false : m.approved,
          updated_at: new Date().toISOString(),
        });
      }
      setConfirmRevoke(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Mission update failed.');
    } finally {
      setBusy(false);
    }
  };

  if (missionId) {
    if (!selected) {
      return (
        <div className="flex flex-col gap-space-6">
          <Link to="/missions" className="inline-flex items-center gap-2 text-on-surface-variant hover:text-on-surface font-label text-label-md">
            <ArrowLeft className="w-4 h-4" />
            <span>Back to Missions</span>
          </Link>
          <EmptyState
            title="Mission not found"
            description={`No Mission with ID ${missionId} was found in your current view.`}
            action={
              <Link to="/missions">
                <Button variant="secondary">Return to Missions</Button>
              </Link>
            }
          />
        </div>
      );
    }

    const rem = computeRemainingPaise(selected.max_total_paise, selected.spent_paise, selected.held_paise);
    const pct = computeBudgetUsedPercent(selected.max_total_paise, selected.spent_paise, selected.held_paise);
    const assistantName = assistants.find((a) => a.agent_id === selected.agent_id)?.display_name ?? selected.agent_id;

    return (
      <div className="flex flex-col gap-space-6">
        <Link to="/missions" className="inline-flex items-center gap-2 text-on-surface-variant hover:text-on-surface font-label text-label-md self-start">
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Missions</span>
        </Link>

        <PageHeader
          title={selected.purpose}
          description={`Assigned to ${assistantName} · Version ${selected.current_version}`}
          actions={
            <>
              {(selected.status === 'DRAFT' || !selected.approved) && selected.status !== 'REVOKED' && (
                <Button variant="primary" disabled={busy} onClick={() => void handleLifecycle(selected, 'approve')}>
                  Approve &amp; activate
                </Button>
              )}
              {selected.status !== 'REVOKED' && selected.status !== 'EXPIRED' && (
                <Link to={`/missions/${selected.mission_id}/edit`}>
                  <Button variant="secondary">Edit Mission</Button>
                </Link>
              )}
              {selected.status === 'ACTIVE' && (
                <Button variant="secondary" disabled={busy} onClick={() => void handleLifecycle(selected, 'pause')}>
                  Pause
                </Button>
              )}
              {selected.status === 'PAUSED' && (
                <Button variant="primary" disabled={busy} onClick={() => void handleLifecycle(selected, 'resume')}>
                  Resume
                </Button>
              )}
              {selected.status !== 'REVOKED' && selected.status !== 'EXPIRED' && (
                <Button variant="critical" disabled={busy} onClick={() => setConfirmRevoke(selected)}>
                  Revoke
                </Button>
              )}
            </>
          }
        />

        {actionError && <ErrorBanner message={actionError} />}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-space-6">
          <section className="lg:col-span-7 bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-5">
            <div className="flex items-center justify-between gap-space-3">
              <h2 className="font-headline text-headline-md text-on-surface">Spending budget</h2>
              <StatusBadge tone={missionStatusTone(selected.status)}>{selected.status}</StatusBadge>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-space-4 py-space-4 border-y border-outline-variant">
              <div>
                <span className="font-label text-label-md text-on-surface-variant block">Maximum budget</span>
                <span className="font-mono text-mono-lg text-on-surface tabular-nums">
                  {formatMinorAmount(selected.max_total_paise, selected.currency)}
                </span>
              </div>
              <div>
                <span className="font-label text-label-md text-on-surface-variant block">Spent / held</span>
                <span className="font-mono text-mono-lg text-on-surface tabular-nums">
                  {formatMinorAmount(selected.spent_paise + selected.held_paise, selected.currency)}
                </span>
              </div>
              <div>
                <span className="font-label text-label-md text-on-surface-variant block">Remaining</span>
                <span className="font-mono text-mono-lg text-primary tabular-nums">{formatMinorAmount(rem, selected.currency)}</span>
              </div>
            </div>
            <div>
              <div
                className="w-full h-2 bg-surface-container-high rounded-full overflow-hidden"
                role="progressbar"
                aria-valuenow={pct}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <div className="h-full bg-restrained-teal rounded-full" style={{ width: `${pct}%` }} />
              </div>
              <p className="font-body text-body-sm text-on-surface-variant mt-space-2">
                {pct}% allocated ({formatMinorAmount(selected.spent_paise, selected.currency)} spent, {formatMinorAmount(selected.held_paise, selected.currency)} currently held).
              </p>
            </div>
          </section>

          <section className="lg:col-span-5 bg-surface-container border border-outline-variant rounded-lg p-space-6">
            <h2 className="font-title text-title-lg text-on-surface pb-space-3 border-b border-outline-variant">
              Policy rules
            </h2>
            <dl className="divide-y divide-outline-variant text-body-sm">
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Max item price</dt>
                <dd className="font-mono text-on-surface tabular-nums">{formatMinorAmount(selected.max_item_price_paise, selected.currency)}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Quantity limit</dt>
                <dd className="font-mono text-on-surface tabular-nums">
                  {selected.max_qty_per_tx}/tx · {selected.max_total_qty} total
                </dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Frequency limit</dt>
                <dd className="font-mono text-on-surface tabular-nums">
                  Ask after {selected.velocity_ask_after} / Block after {selected.velocity_block_after}
                </dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Merchant policy</dt>
                <dd className="text-on-surface">{selected.verified_merchants_only ? 'Verified only' : 'All merchants'}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Price-drift protection</dt>
                <dd className="font-mono text-on-surface tabular-nums">{formatBpsPercent(selected.max_price_drift_bps)}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Signed seller quote</dt>
                <dd className="text-on-surface">{selected.require_seller_quote ? 'Required' : 'Optional'}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">AP2 signed order</dt>
                <dd className="text-on-surface">{selected.require_ap2_evidence ? 'Required' : 'Optional'}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Expires</dt>
                <dd className="font-mono text-on-surface tabular-nums">{formatDateOnly(selected.expires_at)}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Mission ID</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{selected.mission_id}</dd>
              </div>
            </dl>
          </section>
        </div>

        <ConfirmDialog
          open={!!confirmRevoke}
          title="Revoke this Mission?"
          description="Revoking stops any assistant from initiating new payments under this Mission. Existing approvals and unused permits bound to this Mission are invalidated."
          confirmLabel="Revoke Mission"
          busy={busy}
          onConfirm={() => confirmRevoke && void handleLifecycle(confirmRevoke, 'revoke')}
          onCancel={() => setConfirmRevoke(null)}
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-space-6">
      <PageHeader
        title="Missions"
        description="Spending budgets, merchant rules, and transaction limits granted to your AI assistants."
        actions={
          <Link to="/missions/new">
            <Button variant="primary">
              <Plus className="w-4 h-4" aria-hidden="true" />
              <span>Create mission</span>
            </Button>
          </Link>
        }
      />

      {missionsError && <ErrorBanner message={missionsError} tone="warning" />}

      <div className="flex flex-wrap items-center gap-space-2" role="tablist" aria-label="Filter missions by status">
        {[
          { id: 'all' as const, label: `All (${missions.length})` },
          {
            id: 'active' as const,
            label: `Active & draft (${missions.filter((m) => m.status === 'ACTIVE' || m.status === 'PAUSED' || m.status === 'DRAFT').length})`,
          },
          {
            id: 'ended' as const,
            label: `Expired & revoked (${missions.filter((m) => m.status === 'REVOKED' || m.status === 'EXPIRED').length})`,
          },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={filter === tab.id}
            onClick={() => setFilter(tab.id)}
            className={cn(
              'px-space-3 py-space-1 rounded font-label text-label-md border transition-colors duration-state-change',
              filter === tab.id
                ? 'bg-surface-container text-on-surface border-outline-variant'
                : 'bg-transparent text-on-surface-variant border-transparent hover:bg-surface-container-high hover:text-on-surface',
            )}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {missionsLoading ? (
        <LoadingState label="Loading Missions..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No Missions match this view"
          description="Create a Mission to grant bounded spending authority to an AI assistant."
          action={
            <Link to="/missions/new">
              <Button variant="primary">Create mission</Button>
            </Link>
          }
        />
      ) : (
        <section aria-label="Spending missions" className="bg-surface-container border border-outline-variant rounded-lg divide-y divide-outline-variant">
          {filtered.map((m) => {
            const rem = computeRemainingPaise(m.max_total_paise, m.spent_paise, m.held_paise);
            const pct = computeBudgetUsedPercent(m.max_total_paise, m.spent_paise, m.held_paise);
            const assistantName = assistants.find((a) => a.agent_id === m.agent_id)?.display_name ?? m.agent_id;
            return (
              <Link
                key={m.mission_id}
                to={`/missions/${m.mission_id}`}
                className="group block p-space-6 hover:bg-surface-container-low transition-colors duration-state-change"
              >
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-6">
                  <div className="flex-1 min-w-0 flex flex-col gap-space-2">
                    <div className="flex flex-wrap items-center gap-space-3">
                      <h2 className="font-title text-title-lg text-on-surface">{m.purpose}</h2>
                      <StatusBadge tone={missionStatusTone(m.status)}>
                        {m.status.charAt(0) + m.status.slice(1).toLowerCase()}
                      </StatusBadge>
                    </div>
                    <p className="font-body text-body-sm text-on-surface-variant">
                      {assistantName} · Max {m.velocity_ask_after} tx/{m.velocity_window_secs >= 86400 ? 'day' : `${m.velocity_window_secs}s`} ·{' '}
                      {m.verified_merchants_only ? 'Verified merchants only' : 'All merchants'} · Expires {formatDateOnly(m.expires_at)}
                    </p>
                  </div>
                  <div className="flex items-center justify-between lg:justify-end gap-space-6 shrink-0">
                    <div className="w-full sm:w-72 flex flex-col gap-space-2">
                      <div className="flex items-baseline justify-between gap-space-4">
                        <span className="font-mono text-mono-md text-on-surface tabular-nums">
                          {formatMinorAmount(rem, m.currency)} remaining
                        </span>
                        <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
                          {formatMinorAmount(m.spent_paise, m.currency)} / {formatMinorAmount(m.max_total_paise, m.currency)}
                        </span>
                      </div>
                      <div className="w-full h-1.5 bg-surface-container-high rounded-full overflow-hidden">
                        <div className="h-full bg-restrained-teal rounded-full" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                    <ChevronRight className="w-5 h-5 text-on-surface-variant group-hover:text-on-surface shrink-0" aria-hidden="true" />
                  </div>
                </div>
              </Link>
            );
          })}
        </section>
      )}
    </div>
  );
};

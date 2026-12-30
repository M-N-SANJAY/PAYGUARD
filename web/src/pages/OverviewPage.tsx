import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ChevronDown, ChevronUp, ArrowRight } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { EmptyState, ErrorBanner } from '../components/ui/Feedback';
import {
  computeBudgetUsedPercent,
  computeDriftBps,
  computeRemainingPaise,
  formatPaiseINR,
} from '../utils/money';
import { formatDateOnly, formatShortTimeIST } from '../utils/format';

export const OverviewPage: React.FC = () => {
  const {
    missions,
    missionsError,
    assistants,
    activity,
    pendingDecisions,
    mode,
  } = useApp();
  const [techExpanded, setTechExpanded] = useState(false);

  const activeMissions = missions.filter((m) => m.status === 'ACTIVE');
  const primaryMission = activeMissions[0] ?? missions[0];
  const topPending = pendingDecisions[0];
  const activeAssistants = assistants.filter((a) => a.authority_status === 'ACTIVE');
  const recentActivity = activity.slice(0, 5);

  const remaining = primaryMission
    ? computeRemainingPaise(primaryMission.max_total_paise, primaryMission.spent_paise, primaryMission.held_paise)
    : 0;
  const usedPct = primaryMission
    ? computeBudgetUsedPercent(primaryMission.max_total_paise, primaryMission.spent_paise, primaryMission.held_paise)
    : 0;

  return (
    <div className="flex flex-col gap-space-8">
      <PageHeader
        title="Payment protection overview"
        description={
          primaryMission
            ? `PAYGUARD is monitoring ${activeAssistants.length} active ${activeAssistants.length === 1 ? 'assistant' : 'assistants'} across ${activeMissions.length} active ${activeMissions.length === 1 ? 'Mission' : 'Missions'}.`
            : mode === 'live'
              ? 'Sign in and create a Mission to define spending limits for your AI assistants.'
              : 'No active Missions are currently configured.'
        }
        actions={
          <Link to={primaryMission ? `/missions/${primaryMission.mission_id}` : '/missions/new'}>
            <Button variant="secondary">{primaryMission ? 'Manage Mission' : 'Create Mission'}</Button>
          </Link>
        }
      />

      {missionsError && <ErrorBanner message={missionsError} tone="warning" />}

      {/* Prominent Contextual Pending Decision Section */}
      {topPending && (
        <section aria-labelledby="pending-overview-heading">
          <article className="bg-surface-container border border-warning rounded-lg p-space-6 flex flex-col gap-space-4">
            <header className="flex flex-col sm:flex-row sm:items-start justify-between gap-space-4">
              <div className="flex items-start gap-space-3">
                <AlertCircle className="w-5 h-5 text-warning shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <div className="flex flex-wrap items-center gap-space-2">
                    <h2 id="pending-overview-heading" className="font-headline text-headline-md text-on-surface">
                      {topPending.merchant_name}
                    </h2>
                    <StatusBadge tone="warning">Approval required</StatusBadge>
                  </div>
                  <p className="font-body text-body-md text-on-surface mt-space-1">{topPending.summary}</p>
                  <p className="font-body text-body-sm text-on-surface-variant mt-space-1">
                    {topPending.agent_name} · {topPending.mission_name} · {formatShortTimeIST(topPending.timestamp_iso)}
                  </p>
                </div>
              </div>
              <span className="font-label text-label-md text-on-surface-variant shrink-0">
                Paused before payment
              </span>
            </header>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-space-4 py-space-4 border-y border-outline-variant">
              <div>
                <span className="font-label text-label-md text-on-surface-variant block mb-space-1">
                  AI quoted amount
                </span>
                <span className="font-mono text-mono-lg text-on-surface tabular-nums">
                  {topPending.quoted_amount_paise !== undefined
                    ? formatPaiseINR(topPending.quoted_amount_paise)
                    : 'Unavailable'}
                </span>
              </div>
              <div>
                <span className="font-label text-label-md text-on-surface-variant block mb-space-1">
                  Merchant checkout amount
                </span>
                <span className="font-mono text-mono-lg text-on-surface tabular-nums">
                  {formatPaiseINR(topPending.requested_amount_paise)}
                </span>
              </div>
              <div>
                <span className="font-label text-label-md text-on-surface-variant block mb-space-1">
                  Difference
                </span>
                <span className="font-mono text-mono-lg text-on-warning-container tabular-nums">
                  {topPending.quoted_amount_paise !== undefined
                    ? formatPaiseINR(topPending.requested_amount_paise - topPending.quoted_amount_paise, {
                        signed: true,
                      })
                    : '—'}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-space-4">
              <div className="flex flex-wrap items-center gap-space-3">
                <Link to={`/decisions/${topPending.tx_id}`}>
                  <Button variant="primary">Review decision</Button>
                </Link>
                {pendingDecisions.length > 1 && (
                  <Link to="/decisions">
                    <Button variant="secondary">View all ({pendingDecisions.length})</Button>
                  </Link>
                )}
              </div>
              <button
                type="button"
                aria-expanded={techExpanded}
                onClick={() => setTechExpanded((v) => !v)}
                className="inline-flex items-center gap-1 font-label text-label-md text-on-surface-variant hover:text-on-surface px-space-2 py-1 rounded"
              >
                <span>Technical verification</span>
                {techExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </button>
            </div>

            {techExpanded && (
              <dl className="bg-surface-container-low border border-outline-variant rounded p-space-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-space-4">
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Quote check</dt>
                  <dd className="font-body text-body-sm text-on-surface mt-space-1">
                    {topPending.quoted_amount_paise !== undefined
                      ? (() => {
                          const bps = computeDriftBps(topPending.quoted_amount_paise, topPending.requested_amount_paise);
                          return bps !== null ? `Checkout differs by ${(bps / 100).toFixed(1)}%` : 'Quote mismatch';
                        })()
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Merchant trust</dt>
                  <dd className="font-body text-body-sm text-on-surface mt-space-1">
                    {topPending.merchant_trusted ? 'Verified trusted merchant' : 'Not verified'}
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Signed order (AP2)</dt>
                  <dd className="font-body text-body-sm text-on-surface mt-space-1">
                    {topPending.ap2_status === 'VERIFIED' ? 'Verified' : topPending.ap2_status === 'FAILED' ? 'Failed' : 'Not present'}
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Reference</dt>
                  <dd className="font-mono text-mono-sm text-on-surface mt-space-1">{topPending.reference}</dd>
                </div>
              </dl>
            )}
          </article>
        </section>
      )}

      {/* Main 12-column grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-space-8 items-start">
        {/* Left: Active Mission & Connected Assistants */}
        <div className="lg:col-span-5 flex flex-col gap-space-6">
          {primaryMission ? (
            <article className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-5">
              <header className="flex flex-wrap items-baseline justify-between gap-space-2 pb-space-4 border-b border-outline-variant">
                <div>
                  <span className="font-label text-label-sm uppercase text-on-surface-variant block mb-space-1">
                    Active Mission
                  </span>
                  <h2 className="font-headline text-headline-md text-on-surface">{primaryMission.purpose}</h2>
                </div>
                <span className="font-body text-body-sm text-on-surface-variant">
                  {assistants.find((a) => a.agent_id === primaryMission.agent_id)?.display_name ?? primaryMission.agent_id}
                </span>
              </header>

              <div>
                <div className="flex items-baseline justify-between gap-space-4 mb-space-2">
                  <div>
                    <span className="font-label text-label-md text-on-surface-variant block">Remaining budget</span>
                    <span className="font-mono text-mono-lg text-on-surface tabular-nums">
                      {formatPaiseINR(remaining)}
                    </span>
                  </div>
                  <div className="text-right">
                    <span className="font-mono text-mono-sm text-on-surface tabular-nums block">
                      {formatPaiseINR(primaryMission.spent_paise)} spent
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums block">
                      {formatPaiseINR(primaryMission.max_total_paise)} maximum budget
                    </span>
                  </div>
                </div>
                <div
                  className="w-full h-1.5 bg-surface-container-high rounded-full overflow-hidden"
                  role="progressbar"
                  aria-valuenow={usedPct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label={`${primaryMission.purpose} budget used`}
                >
                  <div className="h-full bg-restrained-teal rounded-full" style={{ width: `${usedPct}%` }} />
                </div>
              </div>

              <dl className="divide-y divide-outline-variant border-t border-outline-variant text-body-sm">
                <div className="py-space-2 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Transaction limit</dt>
                  <dd className="text-on-surface font-mono tabular-nums">
                    Maximum {primaryMission.velocity_ask_after} transactions per{' '}
                    {primaryMission.velocity_window_secs >= 86400 ? 'day' : `${primaryMission.velocity_window_secs}s`}
                  </dd>
                </div>
                <div className="py-space-2 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Merchant policy</dt>
                  <dd className="text-on-surface">
                    {primaryMission.verified_merchants_only ? 'Trusted merchants only' : 'All merchants'}
                  </dd>
                </div>
                <div className="py-space-2 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Valid until</dt>
                  <dd className="text-on-surface font-mono tabular-nums">
                    {formatDateOnly(primaryMission.expires_at)}
                  </dd>
                </div>
              </dl>

              <Link
                to={`/missions/${primaryMission.mission_id}`}
                className="inline-flex items-center gap-1.5 font-label text-label-md text-primary hover:underline"
              >
                <span>Open Mission details</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </Link>
            </article>
          ) : (
            <EmptyState
              title="No active Missions"
              description="Create a Mission to set spending limits, merchant rules, and expiry for an AI assistant."
              action={
                <Link to="/missions/new">
                  <Button variant="primary">Create Mission</Button>
                </Link>
              }
            />
          )}

          {/* Connected Assistants Summary */}
          <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6">
            <div className="flex items-center justify-between gap-space-2 pb-space-3 border-b border-outline-variant">
              <h2 className="font-title text-title-lg text-on-surface">Connected assistants</h2>
              <Link to="/assistants" className="font-label text-label-md text-primary hover:underline">
                View all
              </Link>
            </div>
            {assistants.length === 0 ? (
              <p className="font-body text-body-sm text-on-surface-variant pt-space-4">
                No assistants are currently associated with your Missions.
              </p>
            ) : (
              <ul className="divide-y divide-outline-variant">
                {assistants.slice(0, 4).map((a) => (
                  <li key={a.agent_id} className="py-space-3 flex items-center justify-between gap-space-3">
                    <div className="min-w-0">
                      <p className="font-title text-title-md text-on-surface truncate">{a.display_name}</p>
                      <p className="font-body text-body-sm text-on-surface-variant truncate">
                        {a.associated_mission_names.join(', ') || 'No Mission assigned'}
                      </p>
                    </div>
                    <StatusBadge
                      tone={
                        a.authority_status === 'ACTIVE'
                          ? 'teal'
                          : a.authority_status === 'REVOKED'
                            ? 'critical'
                            : 'neutral'
                      }
                    >
                      {a.authority_status === 'ACTIVE'
                        ? 'Active authority'
                        : a.authority_status === 'REVOKED'
                          ? 'Revoked'
                          : 'Registered only'}
                    </StatusBadge>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        {/* Right: Recent Activity */}
        <section className="lg:col-span-7 bg-surface-container border border-outline-variant rounded-lg overflow-hidden">
          <div className="px-space-6 py-space-4 border-b border-outline-variant flex items-center justify-between gap-space-3">
            <h2 className="font-title text-title-lg text-on-surface">Recent payment activity</h2>
            <Link to="/activity" className="font-label text-label-md text-primary hover:underline">
              View all activity
            </Link>
          </div>
          {recentActivity.length === 0 ? (
            <div className="p-space-8 text-center">
              <p className="font-body text-body-md text-on-surface-variant">
                {mode === 'live'
                  ? 'No payment attempts recorded yet for your account. Once an assistant initiates a payment, it will appear here.'
                  : 'No payment activity recorded yet.'}
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-outline-variant">
              {recentActivity.map((item) => {
                const target =
                  item.outcome === 'blocked'
                    ? `/security-block/${item.tx_id}`
                    : item.outcome === 'awaiting' && item.decision === 'ASK_USER'
                      ? `/decisions/${item.tx_id}`
                      : `/activity/${item.tx_id}`;
                return (
                  <li key={item.tx_id}>
                    <Link
                      to={target}
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-space-2 px-space-6 py-space-4 hover:bg-surface-container-low transition-colors duration-state-change"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-space-2">
                          <span className="font-title text-title-md text-on-surface">{item.merchant_name}</span>
                          {item.outcome === 'blocked' && <StatusBadge tone="critical">Blocked</StatusBadge>}
                          {item.outcome === 'awaiting' && item.decision === 'ASK_USER' && (
                            <StatusBadge tone="warning">Approval required</StatusBadge>
                          )}
                          {item.backend_state === 'UNKNOWN' && (
                            <StatusBadge tone="warning">Unknown status</StatusBadge>
                          )}
                        </div>
                        <p className="font-body text-body-sm text-on-surface-variant mt-0.5 truncate">
                          {item.agent_name} · {item.mission_name} · {formatShortTimeIST(item.timestamp_iso)}
                        </p>
                      </div>
                      <div className="flex sm:flex-col items-baseline sm:items-end justify-between gap-1 shrink-0">
                        <span className="font-mono text-mono-md text-on-surface tabular-nums">
                          {formatPaiseINR(item.requested_amount_paise)}
                        </span>
                        <span className="font-body text-body-sm text-on-surface-variant capitalize">
                          {item.outcome === 'completed'
                            ? 'Completed'
                            : item.outcome === 'cancelled'
                              ? 'Cancelled'
                              : item.outcome === 'blocked'
                                ? 'Blocked'
                                : item.outcome === 'failed'
                                  ? 'Needs review'
                                  : item.decision === 'ASK_USER'
                                    ? 'Awaiting you'
                                    : 'Authorized'}
                        </span>
                      </div>
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
};

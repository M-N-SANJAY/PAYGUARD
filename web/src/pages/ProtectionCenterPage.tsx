import React from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { PageHeader } from '../components/ui/PageHeader';
import { StatusBadge } from '../components/ui/StatusBadge';
import { Button } from '../components/ui/Button';

export const ProtectionCenterPage: React.FC = () => {
  const { missions, assistants, merchants, blockedEvents, riskHealth, mode, refreshHealth } = useApp();

  const activeMissions = missions.filter((m) => m.status === 'ACTIVE');
  const activeAssistants = assistants.filter((a) => a.authority_status === 'ACTIVE');
  const revokedAssistants = assistants.filter((a) => a.authority_status === 'REVOKED');
  const trustedMerchants = merchants.filter((m) => m.verification_status === 'VERIFIED');
  const driftProtected = activeMissions.filter((m) => m.max_price_drift_bps >= 0 && m.max_price_drift_bps <= 500);
  const quoteRequired = activeMissions.filter((m) => m.require_seller_quote);

  const controls = [
    {
      label: 'Registered assistants',
      value: `${assistants.length} registered`,
      detail: `${activeAssistants.length} with active payment authority · ${revokedAssistants.length} revoked`,
      tone: 'neutral' as const,
      link: '/assistants',
    },
    {
      label: 'Active Missions',
      value: `${activeMissions.length} active`,
      detail: `${missions.length} total Missions enforcing budgets, frequency, and expiry`,
      tone: activeMissions.length > 0 ? ('teal' as const) : ('neutral' as const),
      link: '/missions',
    },
    {
      label: 'Merchant policies',
      value: mode === 'live' ? 'Server enforced' : `${trustedMerchants.length} trusted`,
      detail:
        mode === 'live'
          ? 'Verified-merchant checks enforced server-side on every request (consumer list endpoint pending)'
          : 'Exact canonical domain and registered payee checks active',
      tone: 'teal' as const,
      link: '/merchants',
    },
    {
      label: 'Price-drift protection',
      value: `${driftProtected.length} / ${activeMissions.length} Missions`,
      detail: 'Pauses checkout requests when merchant totals exceed your configured drift threshold',
      tone: 'teal' as const,
      link: '/missions',
    },
    {
      label: 'Signed-order verification',
      value: `${quoteRequired.length} / ${activeMissions.length} Missions`,
      detail: 'Seller-signed quotes and AP2 mandates validated before permit issuance',
      tone: 'teal' as const,
      link: '/activity',
    },
    {
      label: 'Blocked attempts & revocations',
      value: `${blockedEvents.length} blocked`,
      detail: `${revokedAssistants.length} assistant revocations recorded in current view`,
      tone: blockedEvents.length > 0 ? ('warning' as const) : ('neutral' as const),
      link: '/activity',
    },
  ];

  return (
    <div className="flex flex-col gap-space-8">
      <PageHeader
        title="Protection center"
        description="Real payment protection controls enforced by PAYGUARD. Device, SIM-swap, screen-sharing, and accessibility scans are intentionally not fabricated."
        actions={
          mode === 'live' ? (
            <Button variant="secondary" size="sm" onClick={() => void refreshHealth()}>
              Refresh risk status
            </Button>
          ) : undefined
        }
      />

      <section className="bg-surface-container border border-outline-variant rounded-lg divide-y divide-outline-variant">
        {controls.map((c) => (
          <div key={c.label} className="p-space-6 flex flex-col sm:flex-row sm:items-center justify-between gap-space-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-space-3">
                <h2 className="font-title text-title-lg text-on-surface">{c.label}</h2>
                <StatusBadge tone={c.tone}>{c.value}</StatusBadge>
              </div>
              <p className="font-body text-body-sm text-on-surface-variant mt-space-1">{c.detail}</p>
            </div>
            <Link to={c.link} className="font-label text-label-md text-primary hover:underline shrink-0">
              Inspect
            </Link>
          </div>
        ))}
      </section>

      <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-3">
        <div className="flex flex-wrap items-center justify-between gap-space-3">
          <h2 className="font-title text-title-lg text-on-surface">External risk intelligence (Tazama v4.0.0)</h2>
          <StatusBadge
            tone={
              riskHealth?.status === 'ok'
                ? 'teal'
                : riskHealth?.status === 'degraded'
                  ? 'warning'
                  : riskHealth?.status === 'unavailable'
                    ? 'critical'
                    : 'neutral'
            }
          >
            {riskHealth ? riskHealth.status.toUpperCase() : mode === 'dev_preview' ? 'Not polled in fixture mode' : 'Unavailable'}
          </StatusBadge>
        </div>
        <p className="font-body text-body-sm text-on-surface-variant">
          External risk intelligence supplements PAYGUARD checks and fails closed when unavailable. It can escalate or block a request, but never overrides a core PAYGUARD hard block or issues payment permits.
        </p>
        {riskHealth && (
          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-space-4 pt-space-3 border-t border-outline-variant text-body-sm">
            <div>
              <dt className="text-on-surface-variant">TMS reachable</dt>
              <dd className="font-mono text-on-surface">{riskHealth.tms_reachable ? 'Yes' : 'No'}</dd>
            </div>
            <div>
              <dt className="text-on-surface-variant">NATS connected</dt>
              <dd className="font-mono text-on-surface">{riskHealth.nats_connected ? 'Yes' : 'No'}</dd>
            </div>
            <div>
              <dt className="text-on-surface-variant">Circuit breaker</dt>
              <dd className="font-mono text-on-surface">{riskHealth.circuit_state ?? '—'}</dd>
            </div>
          </dl>
        )}
      </section>
    </div>
  );
};

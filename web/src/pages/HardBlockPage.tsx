import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ShieldX, AlertCircle, UserX, Shield, CheckCircle2, Bot, Receipt, ShieldCheck } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { paymentService } from '../services/paymentService';
import { FocusedShell } from '../components/layout/FocusedShell';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { EmptyState, ErrorBanner, LoadingState } from '../components/ui/Feedback';
import { formatMinorAmount } from '../utils/money';
import { formatTimestampIST, mapPaymentAttemptToActivity, reasonCodeToPlainLanguage } from '../utils/format';
import type { ActivityRecord } from '../types/domain';

export const HardBlockPage: React.FC = () => {
  const { txId } = useParams<{ txId: string }>();
  const { activity, mode, isAuthenticated, revokeAssistantLocal, addLookedUpActivity } = useApp();
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [revoked, setRevoked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const cached = activity.find((r) => r.tx_id === txId);
  const [record, setRecord] = useState<ActivityRecord | undefined>(cached);

  useEffect(() => {
    setRecord(cached);
    if (!cached && mode === 'live' && isAuthenticated && txId) {
      setLoading(true);
      paymentService
        .getPaymentAttempt(txId)
        .then((att) => {
          const mapped = mapPaymentAttemptToActivity(att);
          addLookedUpActivity(mapped);
          setRecord(mapped);
        })
        .catch((err) => {
          setError(err instanceof Error ? err.message : 'Unable to load security event.');
        })
        .finally(() => setLoading(false));
    }
  }, [cached, mode, isAuthenticated, txId, addLookedUpActivity]);

  if (loading) {
    return (
      <FocusedShell backTo="/activity" backLabel="Activity">
        <LoadingState label="Loading security event..." />
      </FocusedShell>
    );
  }

  if (!record) {
    return (
      <FocusedShell backTo="/activity" backLabel="Activity">
        <EmptyState
          title="Security event not found"
          description="No blocked payment record with that reference was found."
          action={
            <Link to="/activity">
              <Button variant="secondary">Return to Activity</Button>
            </Link>
          }
        />
      </FocusedShell>
    );
  }

  const handleRevoke = async () => {
    setError(null);
    setBusy(true);
    try {
      if (mode === 'live') {
        await paymentService.revokeAssistantCapability(
          record.agent_id,
          record.mission_id,
          `Revoked after security block on ${record.tx_id}`,
        );
      }
      revokeAssistantLocal(record.agent_id, record.mission_id);
      setRevoked(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke assistant access.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <FocusedShell backTo="/activity" backLabel="Activity">
      <section aria-labelledby="hardblock-heading" className="flex flex-col gap-space-3">
        <div className="flex flex-wrap items-center gap-space-2">
          <StatusBadge tone="critical">
            <ShieldX className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Security block · Cannot be approved</span>
          </StatusBadge>
          <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
            {formatTimestampIST(record.timestamp_iso)}
          </span>
        </div>

        <h1 id="hardblock-heading" className="font-headline text-headline-lg text-on-surface">
          PAYGUARD blocked this payment.
        </h1>
        <p className="font-title text-title-md text-on-surface-variant">{record.summary}</p>
      </section>

      {error && <ErrorBanner message={error} />}

      <section className="bg-surface-container border border-outline-variant rounded-lg overflow-hidden">
        {/* Anchors */}
        <div className="px-space-6 py-space-4 border-b border-outline-variant bg-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-space-4">
          <div className="flex items-center gap-space-3">
            <span className="w-9 h-9 rounded bg-surface-container border border-outline-variant flex items-center justify-center font-label text-label-lg text-on-surface shrink-0">
              {record.merchant_name.slice(0, 2).toUpperCase()}
            </span>
            <div>
              <p className="font-title text-title-lg text-on-surface">{record.merchant_name}</p>
              <p className="font-mono text-mono-sm text-on-surface-variant">{record.merchant_domain}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-space-6 gap-y-space-2">
            <div>
              <span className="font-label text-label-md text-on-surface-variant block">Requested amount</span>
              <span className="font-mono text-mono-md text-on-surface tabular-nums">
                {formatMinorAmount(record.requested_amount_paise, record.currency)}
              </span>
            </div>
            <div>
              <span className="font-label text-label-md text-on-surface-variant block">AI assistant</span>
              <span className="font-body text-body-sm text-on-surface">{record.agent_name}</span>
            </div>
            <div>
              <span className="font-label text-label-md text-on-surface-variant block">Verification result</span>
              <span className="font-body text-body-sm text-critical font-medium">Blocked before authorization</span>
            </div>
          </div>
        </div>

        {/* Exact mismatch callout */}
        <div className="px-space-6 py-space-4 border-b border-outline-variant bg-critical-container/35 flex items-start gap-space-3">
          <AlertCircle className="w-5 h-5 text-critical mt-0.5 shrink-0" aria-hidden="true" />
          <div>
            <span className="font-label text-label-md text-on-critical-container block">
              Detected verification failure
            </span>
            <p className="font-body text-body-md text-on-critical-container mt-0.5">
              {record.reason_codes.length > 0
                ? record.reason_codes.map(reasonCodeToPlainLanguage).join(' ')
                : record.summary}
            </p>
          </div>
        </div>

        {/* 3-part distinction */}
        <div className="divide-y divide-outline-variant">
          <div className="p-space-6 grid grid-cols-1 sm:grid-cols-[200px_1fr] gap-space-2 sm:gap-space-6 items-start">
            <div className="flex items-center gap-space-2">
              <Bot className="w-4 h-4 text-on-surface-variant shrink-0" aria-hidden="true" />
              <span className="font-label text-label-lg text-on-surface">What the assistant requested</span>
            </div>
            <p className="font-body text-body-md text-on-surface-variant">
              {record.mismatch_ai_summary ??
                `${record.agent_name} initiated a request for ${formatMinorAmount(record.quoted_amount_paise ?? record.requested_amount_paise, record.currency)} at ${record.merchant_name}.`}
            </p>
          </div>

          <div className="p-space-6 grid grid-cols-1 sm:grid-cols-[200px_1fr] gap-space-2 sm:gap-space-6 items-start">
            <div className="flex items-center gap-space-2">
              <Receipt className="w-4 h-4 text-critical shrink-0" aria-hidden="true" />
              <span className="font-label text-label-lg text-on-surface">What checkout presented</span>
            </div>
            <p className="font-body text-body-md text-on-surface-variant">
              {record.mismatch_checkout_summary ??
                `Checkout requested ${formatMinorAmount(record.requested_amount_paise, record.currency)} from domain ${record.merchant_domain}.`}
            </p>
          </div>

          <div className="p-space-6 grid grid-cols-1 sm:grid-cols-[200px_1fr] gap-space-2 sm:gap-space-6 items-start">
            <div className="flex items-center gap-space-2">
              <ShieldCheck className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
              <span className="font-label text-label-lg text-on-surface">What PAYGUARD verified</span>
            </div>
            <p className="font-body text-body-md text-on-surface-variant">
              {record.mismatch_verification_summary ??
                'Integrity verification failed. PAYGUARD issued zero payment permits and did not authorize dispatch.'}{' '}
              {record.provider_confirmed_no_debit
                ? 'No provider authorization was sent for this blocked request.'
                : 'No debit-free confirmation has been reported by a payment provider.'}
            </p>
          </div>
        </div>

        {/* Expandable security details */}
        {detailsOpen && (
          <div className="px-space-6 py-space-6 border-t border-outline-variant bg-surface-container-low">
            <h2 className="font-title text-title-md text-on-surface mb-space-4">
              Security verification record
            </h2>
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-space-4">
              <div>
                <dt className="font-label text-label-md text-on-surface-variant">Incident reference</dt>
                <dd className="font-mono text-mono-sm text-on-surface mt-space-1">{record.reference}</dd>
              </div>
              <div>
                <dt className="font-label text-label-md text-on-surface-variant">Timestamp</dt>
                <dd className="font-mono text-mono-sm text-on-surface mt-space-1">{formatTimestampIST(record.timestamp_iso)}</dd>
              </div>
              <div>
                <dt className="font-label text-label-md text-on-surface-variant">Merchant domain</dt>
                <dd className="font-mono text-mono-sm text-on-surface mt-space-1">
                  {record.merchant_domain} ({record.merchant_trusted ? 'Trusted' : 'Not trusted'})
                </dd>
              </div>
              <div>
                <dt className="font-label text-label-md text-on-surface-variant">Override policy</dt>
                <dd className="font-body text-body-sm text-on-surface mt-space-1">
                  Disabled — hard blocks cannot be overridden
                </dd>
              </div>
            </dl>
          </div>
        )}

        {/* Action Hierarchy: Primary = Revoke Assistant Access, Secondary = View Security Details */}
        {!revoked ? (
          <div className="px-space-6 py-space-6 bg-surface-container-low border-t border-outline-variant flex flex-col gap-space-4">
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-space-3">
              <Button variant="critical" size="lg" className="flex-1" disabled={busy} onClick={() => void handleRevoke()}>
                <UserX className="w-4 h-4" aria-hidden="true" />
                <span>{busy ? 'Revoking...' : 'Revoke assistant access'}</span>
              </Button>
              <Button
                variant="secondary"
                size="lg"
                className="flex-1"
                aria-expanded={detailsOpen}
                onClick={() => setDetailsOpen((v) => !v)}
              >
                <Shield className="w-4 h-4" aria-hidden="true" />
                <span>{detailsOpen ? 'Hide security details' : 'View security details'}</span>
              </Button>
            </div>
            <p className="font-body text-body-sm text-on-surface-variant">
              This payment cannot be approved or overridden. Revoking {record.agent_name} stops it from initiating further payment requests under this Mission.
            </p>
          </div>
        ) : (
          <div className="px-space-6 py-space-6 bg-surface-container-low border-t border-outline-variant flex flex-col sm:flex-row sm:items-center justify-between gap-space-4">
            <div className="flex items-start gap-space-3">
              <CheckCircle2 className="w-5 h-5 text-primary mt-0.5 shrink-0" aria-hidden="true" />
              <div>
                <h3 className="font-title text-title-md text-on-surface">{record.agent_name} access revoked</h3>
                <p className="font-body text-body-sm text-on-surface-variant">
                  Payment authority for Mission {record.mission_name} has been revoked.
                </p>
              </div>
            </div>
            <Link to="/assistants">
              <Button variant="secondary">View assistants</Button>
            </Link>
          </div>
        )}
      </section>
    </FocusedShell>
  );
};

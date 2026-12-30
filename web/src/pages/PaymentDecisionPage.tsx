import React, { useEffect, useState } from 'react';
import { Link, Navigate, useParams } from 'react-router-dom';
import { PauseCircle, Ban, ChevronDown, ChevronUp, CheckCircle2, Lock } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { missionService } from '../services/missionService';
import { paymentService } from '../services/paymentService';
import { FocusedShell } from '../components/layout/FocusedShell';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { EmptyState, ErrorBanner, LoadingState } from '../components/ui/Feedback';
import { computeDriftBps, formatBpsPercent, formatMinorAmount } from '../utils/money';
import { formatTimestampIST, mapPaymentAttemptToActivity } from '../utils/format';
import type { ActivityRecord } from '../types/domain';

export const PaymentDecisionPage: React.FC = () => {
  const { txId } = useParams<{ txId: string }>();
  const { activity, mode, isAuthenticated, updateActivityRecord, addLookedUpActivity, refreshActivity } = useApp();
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [resolved, setResolved] = useState<'cancelled' | 'approved' | null>(null);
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
          setError(err instanceof Error ? err.message : 'Unable to load payment request.');
        })
        .finally(() => setLoading(false));
    }
  }, [cached, mode, isAuthenticated, txId, addLookedUpActivity]);

  if (loading) {
    return (
      <FocusedShell backTo="/decisions" backLabel="Decision inbox">
        <LoadingState label="Loading payment decision..." />
      </FocusedShell>
    );
  }

  if (!record) {
    return (
      <FocusedShell backTo="/decisions" backLabel="Decision inbox">
        <EmptyState
          title="Decision not found"
          description="This payment request is not in your pending review queue."
          action={
            <Link to="/activity">
              <Button variant="secondary">Open Activity</Button>
            </Link>
          }
        />
      </FocusedShell>
    );
  }

  // Hard-blocked records must NEVER expose an approval or override UI.
  if (record.decision === 'BLOCK' || record.outcome === 'blocked') {
    return <Navigate to={`/security-block/${record.tx_id}`} replace />;
  }

  const canApprove =
    record.decision === 'ASK_USER' &&
    record.outcome === 'awaiting' &&
    record.allow_step_up_approval &&
    !resolved;

  const diffPaise =
    record.quoted_amount_paise !== undefined
      ? record.requested_amount_paise - record.quoted_amount_paise
      : null;
  const driftBps =
    record.quoted_amount_paise !== undefined
      ? computeDriftBps(record.quoted_amount_paise, record.requested_amount_paise)
      : null;

  const handleCancel = async () => {
    setError(null);
    setBusy(true);
    try {
      if (mode === 'live') {
        if (!isAuthenticated) {
          throw new Error('Authentication required. Sign in with your passkey before cancelling this payment.');
        }
        const updated = await paymentService.cancelPayment(record.tx_id);
        updateActivityRecord(record.tx_id, () => mapPaymentAttemptToActivity(updated));
        await refreshActivity();
      } else {
        updateActivityRecord(record.tx_id, (prev) => ({
          ...prev,
          outcome: 'cancelled',
          backend_state: 'CANCELLED',
          allow_step_up_approval: false,
          summary: 'Cancelled by you during step-up review.',
        }));
      }
      setResolved('cancelled');
      setConfirming(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to cancel payment.');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmApprove = async () => {
    if (!canApprove) return;
    setError(null);
    setBusy(true);
    try {
      if (mode === 'live') {
        if (!isAuthenticated) {
          throw new Error('Authentication required. Sign in with your passkey before approving this payment.');
        }
        if (!record.checkout_hash) {
          throw new Error('Missing checkout hash from gateway; cannot bind single-use approval safely.');
        }
        // Single-use approval bound strictly to exact tx_id, checkout_hash, merchant, payee, and amount_paise.
        // Never generates approval tokens client-side.
        await missionService.createTxApproval(record.mission_id, {
          tx_id: record.tx_id,
          checkout_hash: record.checkout_hash,
          merchant_id: record.merchant_id,
          payee_id: record.payee_id,
          amount_paise: record.requested_amount_paise,
          currency: record.currency,
          expires_in_seconds: 300,
        });
        await refreshActivity();
      }
      updateActivityRecord(record.tx_id, (prev) => ({
        ...prev,
        outcome: mode === 'live' ? 'awaiting' : 'completed',
        decision: mode === 'live' ? 'ASK_USER' : 'ALLOW',
        backend_state: mode === 'live' ? 'APPROVAL_RECORDED' : 'APPROVED_FIXTURE',
        allow_step_up_approval: false,
        summary: `Single-use approval recorded for ${formatMinorAmount(record.requested_amount_paise, record.currency)}.`,
      }));
      setResolved('approved');
      setConfirming(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to submit approval.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <FocusedShell backTo="/decisions" backLabel="Needs your review">
      <div className="flex flex-col gap-space-3">
        <div className="flex flex-wrap items-center gap-space-2">
          <StatusBadge tone="warning">
            <PauseCircle className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Payment paused · Approval required</span>
          </StatusBadge>
          <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
            {formatTimestampIST(record.timestamp_iso)}
          </span>
        </div>

        <h1 className="font-headline text-headline-lg text-on-surface">
          {record.summary}
        </h1>
        <p className="font-title text-title-md text-on-surface-variant">
          {diffPaise !== null && diffPaise > 0
            ? 'The merchant is requesting more than the amount your AI assistant originally quoted.'
            : 'PAYGUARD paused this request before payment authorization so you can review it.'}
        </p>
      </div>

      {error && <ErrorBanner message={error} />}

      <section className="bg-surface-container border border-outline-variant rounded-lg overflow-hidden">
        {/* Anchors */}
        <div className="px-space-6 py-space-4 border-b border-outline-variant bg-surface-container-low flex flex-col sm:flex-row sm:items-center justify-between gap-space-3">
          <div className="flex items-center gap-space-3">
            <span className="w-9 h-9 rounded bg-surface-container border border-outline-variant flex items-center justify-center font-label text-label-lg text-on-surface font-semibold shrink-0">
              {record.merchant_name.slice(0, 2).toUpperCase()}
            </span>
            <div>
              <p className="font-title text-title-lg text-on-surface">{record.merchant_name}</p>
              <p className="font-mono text-mono-sm text-on-surface-variant">{record.merchant_domain}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-space-6 gap-y-space-1">
            <div>
              <span className="font-label text-label-md text-on-surface-variant block">AI assistant</span>
              <span className="font-body text-body-sm text-on-surface font-medium">{record.agent_name}</span>
            </div>
            <div>
              <span className="font-label text-label-md text-on-surface-variant block">Mission</span>
              <span className="font-body text-body-sm text-on-surface font-medium">{record.mission_name}</span>
            </div>
          </div>
        </div>

        {/* Comparison */}
        <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-outline-variant border-b border-outline-variant">
          <div className="p-space-6 flex flex-col gap-space-1">
            <span className="font-label text-label-md text-on-surface-variant">AI quoted amount</span>
            <span className="font-mono text-mono-lg text-on-surface tabular-nums">
              {record.quoted_amount_paise !== undefined
                ? formatMinorAmount(record.quoted_amount_paise, record.currency)
                : 'Unavailable'}
            </span>
            <span className="font-body text-body-sm text-on-surface-variant">Original quote</span>
          </div>
          <div className="p-space-6 flex flex-col gap-space-1">
            <span className="font-label text-label-md text-on-surface-variant">Merchant checkout amount</span>
            <span className="font-mono text-mono-lg text-on-surface tabular-nums">
              {formatMinorAmount(record.requested_amount_paise, record.currency)}
            </span>
            <span className="font-body text-body-sm text-on-surface-variant">Requested at payment</span>
          </div>
          <div className="p-space-6 flex flex-col gap-space-1 bg-warning-container/45">
            <span className="font-label text-label-md text-on-warning-container">Difference</span>
            <span className="font-mono text-mono-lg text-on-warning-container tabular-nums">
              {diffPaise !== null ? formatMinorAmount(diffPaise, record.currency, { signed: true }) : '—'}
            </span>
            <span className="font-body text-body-sm text-on-warning-container tabular-nums">
              {driftBps !== null ? `${driftBps >= 0 ? '+' : ''}${(driftBps / 100).toFixed(1)}% vs quote` : 'No quote available'}
            </span>
          </div>
        </div>

        {/* Explanation */}
        <div className="p-space-6 flex flex-col gap-space-4">
          <div className="flex flex-col gap-space-2">
            <h2 className="font-title text-title-md text-on-surface">Why PAYGUARD paused this request</h2>
            <p className="font-body text-body-md text-on-surface-variant">
              Your <strong className="font-medium text-on-surface">{record.mission_name}</strong> Mission{' '}
              {record.drift_threshold_bps !== undefined
                ? `allows up to ${formatBpsPercent(record.drift_threshold_bps)} price drift above a quote.`
                : 'requires explicit review for this checkout.'}{' '}
              {record.provider_confirmed_no_debit
                ? 'PAYGUARD paused the request before any provider authorization was sent.'
                : 'Payment remains paused awaiting your decision.'}
            </p>
          </div>

          <div className="border-t border-outline-variant pt-space-4">
            <button
              type="button"
              aria-expanded={detailsOpen}
              onClick={() => setDetailsOpen((v) => !v)}
              className="inline-flex items-center gap-space-1 text-primary hover:text-on-primary-container font-label text-label-lg"
            >
              {detailsOpen ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              <span>View payment verification details</span>
            </button>

            {detailsOpen && (
              <dl className="mt-space-4 pt-space-4 border-t border-outline-variant grid grid-cols-1 sm:grid-cols-2 gap-space-4">
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Decision reference</dt>
                  <dd className="font-mono text-mono-sm text-on-surface mt-space-1">{record.reference}</dd>
                </div>
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Merchant trust status</dt>
                  <dd className="font-body text-body-sm text-on-surface mt-space-1">
                    {record.merchant_trusted ? 'Trusted merchant (verified)' : 'Not verified'}
                  </dd>
                </div>
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Mission version</dt>
                  <dd className="font-mono text-mono-sm text-on-surface mt-space-1">v{record.mission_version}</dd>
                </div>
                <div>
                  <dt className="font-label text-label-md text-on-surface-variant">Signed order (AP2)</dt>
                  <dd className="font-body text-body-sm text-on-surface mt-space-1">
                    {record.ap2_status === 'VERIFIED' ? 'Verified' : record.ap2_status === 'FAILED' ? 'Failed' : 'Not present'}
                  </dd>
                </div>
              </dl>
            )}
          </div>
        </div>

        {/* Action Bar: Primary = Cancel payment, Secondary = Approve this payment once */}
        {!resolved && !confirming && (
          <div className="px-space-6 py-space-6 bg-surface-container-low border-t border-outline-variant flex flex-col gap-space-4">
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-space-3">
              <Button variant="dark" size="lg" className="flex-1" disabled={busy} onClick={() => void handleCancel()}>
                <Ban className="w-4 h-4" aria-hidden="true" />
                <span>{busy ? 'Cancelling...' : 'Cancel payment'}</span>
              </Button>
              {canApprove && (
                <Button variant="warning" size="lg" className="flex-1" disabled={busy} onClick={() => setConfirming(true)}>
                  Approve this payment once
                </Button>
              )}
            </div>
            {canApprove && (
              <p className="font-body text-body-sm text-on-surface-variant">
                A single-use approval applies only to this {record.merchant_name} checkout of{' '}
                <span className="font-mono font-medium text-on-surface tabular-nums">
                  {formatMinorAmount(record.requested_amount_paise, record.currency)}
                </span>
                . It does not change your {record.mission_name} Mission limit.
              </p>
            )}
          </div>
        )}

        {/* Confirmation step binding approval to exact payment */}
        {confirming && canApprove && (
          <div className="px-space-6 py-space-6 bg-surface-container-low border-t border-outline-variant flex flex-col gap-space-4">
            <div className="flex items-start justify-between gap-space-4">
              <div className="flex flex-col gap-space-1">
                <div className="flex items-center gap-space-2">
                  <Lock className="w-4 h-4 text-on-warning-container" aria-hidden="true" />
                  <h3 className="font-title text-title-md text-on-surface">Confirm single-use approval</h3>
                </div>
                <p className="font-body text-body-sm text-on-surface-variant">
                  This approval binds strictly to transaction <span className="font-mono">{record.tx_id}</span> for{' '}
                  <span className="font-mono font-medium text-on-surface tabular-nums">
                    {formatMinorAmount(record.requested_amount_paise, record.currency)}
                  </span>{' '}
                  at {record.merchant_name} ({record.merchant_domain}).
                  {mode === 'live' ? ' Your authenticated session is sent to the PAYGUARD backend; no token is generated in your browser.' : ' (Development fixture simulation — no live payment occurs.)'}
                </p>
              </div>
              <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
                Back
              </Button>
            </div>
            <div className="flex flex-col sm:flex-row justify-end gap-space-3">
              <Button variant="dark" onClick={() => void handleCancel()} disabled={busy}>
                Cancel payment
              </Button>
              <Button variant="warning" onClick={() => void handleConfirmApprove()} disabled={busy}>
                {busy ? 'Submitting approval...' : `Confirm ${formatMinorAmount(record.requested_amount_paise, record.currency)} approval`}
              </Button>
            </div>
          </div>
        )}

        {/* Resolved state */}
        {resolved && (
          <div className="px-space-6 py-space-6 bg-surface-container-low border-t border-outline-variant flex flex-col sm:flex-row sm:items-center justify-between gap-space-4">
            <div className="flex items-start gap-space-3">
              <CheckCircle2 className="w-5 h-5 text-primary mt-0.5 shrink-0" aria-hidden="true" />
              <div>
                <h3 className="font-title text-title-md text-on-surface">
                  {resolved === 'cancelled' ? 'Payment cancelled' : 'Single-use approval recorded'}
                </h3>
                <p className="font-body text-body-sm text-on-surface-variant">
                  {resolved === 'cancelled'
                    ? `${record.agent_name} will not receive approval for ${formatMinorAmount(record.requested_amount_paise, record.currency)}.`
                    : `Bound strictly to ${record.tx_id} for ${formatMinorAmount(record.requested_amount_paise, record.currency)}. Ready for the assistant to resume execution.`}
                </p>
              </div>
            </div>
            <Link to="/decisions">
              <Button variant="secondary">Return to inbox</Button>
            </Link>
          </div>
        )}
      </section>
    </FocusedShell>
  );
};

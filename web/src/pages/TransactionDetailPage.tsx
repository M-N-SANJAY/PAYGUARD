import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, ChevronDown, ChevronUp, Download, RefreshCw } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { paymentService } from '../services/paymentService';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { PermitTimeline } from '../components/ui/PermitTimeline';
import { EmptyState, ErrorBanner, LoadingState } from '../components/ui/Feedback';
import { ExportEvidenceModal } from '../components/activity/ExportEvidenceModal';
import { formatMinorAmount } from '../utils/money';
import { buildPermitLifecycle, formatTimestampIST, mapPaymentAttemptToActivity, reasonCodeToPlainLanguage } from '../utils/format';
import type { ActivityRecord } from '../types/domain';

export const TransactionDetailPage: React.FC = () => {
  const { txId } = useParams<{ txId: string }>();
  const { activity, mode, isAuthenticated, addLookedUpActivity, updateActivityRecord } = useApp();
  const [techOpen, setTechOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [reconciling, setReconciling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const cached = activity.find((r) => r.tx_id === txId);
  const [record, setRecord] = useState<ActivityRecord | undefined>(cached);

  useEffect(() => {
    setRecord(cached);
    if (!cached && mode === 'live' && txId) {
      setLoading(true);
      setError(null);
      paymentService
        .getPaymentAttempt(txId)
        .then((att) => {
          const mapped = mapPaymentAttemptToActivity(att);
          addLookedUpActivity(mapped);
          setRecord(mapped);
        })
        .catch((err) => {
          setError(err instanceof Error ? err.message : 'Unable to fetch payment details.');
        })
        .finally(() => setLoading(false));
    }
  }, [cached, mode, txId, addLookedUpActivity]);

  if (loading) {
    return <LoadingState label="Loading transaction details..." />;
  }

  if (!record) {
    return (
      <div className="flex flex-col gap-space-6">
        <Link to="/activity" className="inline-flex items-center gap-2 text-on-surface-variant hover:text-on-surface font-label text-label-md self-start">
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Activity</span>
        </Link>
        {error && <ErrorBanner message={error} />}
        <EmptyState
          title="Transaction not found"
          description="No payment record was found for that transaction reference."
          action={
            <Link to="/activity">
              <Button variant="secondary">Return to Activity</Button>
            </Link>
          }
        />
      </div>
    );
  }

  const stages = buildPermitLifecycle({
    decision: record.decision,
    backendState: record.backend_state,
    permitState: record.permit_state,
    timestamps: record.permit_timestamps,
  });

  const canReconcile =
    mode === 'live' && ['SENT', 'CAPTURE_SENT', 'UNKNOWN'].includes(record.backend_state.toUpperCase());

  const handleReconcile = async () => {
    setReconciling(true);
    setError(null);
    setNotice(null);
    try {
      const res = await paymentService.reconcilePayment(record.tx_id);
      updateActivityRecord(record.tx_id, (prev) => ({
        ...prev,
        backend_state: res.state,
        outcome: res.state === 'SUCCEEDED' ? 'completed' : res.state === 'FAILED' ? 'failed' : prev.outcome,
      }));
      setNotice(`Reconciliation completed. Current backend state: ${res.state}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reconciliation failed.');
    } finally {
      setReconciling(false);
    }
  };

  return (
    <div className="flex flex-col gap-space-6">
      <Link to="/activity" className="inline-flex items-center gap-2 text-on-surface-variant hover:text-on-surface font-label text-label-md self-start">
        <ArrowLeft className="w-4 h-4" />
        <span>Back to Activity</span>
      </Link>

      <PageHeader
        title={`${record.merchant_name} — ${formatMinorAmount(record.requested_amount_paise, record.currency)}`}
        description={`Reference ${record.reference} · ${formatTimestampIST(record.timestamp_iso)}`}
        actions={
          <>
            {record.ap2_status === 'VERIFIED' && <StatusBadge tone="teal">AP2 Verified</StatusBadge>}
            {record.ap2_status === 'FAILED' && <StatusBadge tone="critical">AP2 Failed</StatusBadge>}
            <StatusBadge
              tone={
                record.outcome === 'blocked' || record.outcome === 'failed'
                  ? 'critical'
                  : record.backend_state === 'UNKNOWN' || (record.outcome === 'awaiting' && record.decision === 'ASK_USER')
                    ? 'warning'
                    : record.outcome === 'completed'
                      ? 'teal'
                      : 'neutral'
              }
            >
              {record.backend_state}
            </StatusBadge>
            <Button variant="secondary" size="sm" onClick={() => setExportOpen(true)}>
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export VPEB</span>
            </Button>
            {canReconcile && (
              <Button variant="secondary" size="sm" disabled={reconciling} onClick={() => void handleReconcile()}>
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{reconciling ? 'Reconciling...' : 'Reconcile status'}</span>
              </Button>
            )}
          </>
        }
      />

      {error && <ErrorBanner message={error} />}
      {notice && <ErrorBanner tone="info" message={notice} />}

      <PermitTimeline
        stages={stages}
        subtitle={
          record.backend_state === 'UNKNOWN'
            ? 'Outcome is unknown. PAYGUARD blocks blind retries until provider reconciliation resolves the state.'
            : record.decision === 'BLOCK'
              ? 'Blocked before permit issuance.'
              : record.permit_state === 'CAPTURED' || record.backend_state === 'SUCCEEDED'
                ? 'Authorized and captured.'
                : 'Stages reflect recorded backend and provider responses only.'
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-space-6">
        <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6">
          <h2 className="font-title text-title-lg text-on-surface pb-space-3 border-b border-outline-variant">
            Transaction summary
          </h2>
          <dl className="divide-y divide-outline-variant text-body-sm">
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Merchant</dt>
              <dd className="text-on-surface text-right">
                {record.merchant_name}{' '}
                <span className="font-mono text-mono-sm text-on-surface-variant block">{record.merchant_domain}</span>
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Requested amount</dt>
              <dd className="font-mono text-on-surface tabular-nums">{formatMinorAmount(record.requested_amount_paise, record.currency)}</dd>
            </div>
            {record.quoted_amount_paise !== undefined && (
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Original quote</dt>
                <dd className="font-mono text-on-surface tabular-nums">{formatMinorAmount(record.quoted_amount_paise, record.currency)}</dd>
              </div>
            )}
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">AP2 verification</dt>
              <dd className="text-on-surface">
                {record.ap2_status === 'VERIFIED' ? 'Verified' : record.ap2_status === 'FAILED' ? 'Failed' : 'Not present'}
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">AI assistant</dt>
              <dd className="text-on-surface">{record.agent_name}</dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Mission</dt>
              <dd className="text-on-surface">
                <Link to={`/missions/${record.mission_id}`} className="text-primary hover:underline">
                  {record.mission_name}
                </Link>
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Decision</dt>
              <dd className="text-on-surface font-medium">{record.decision}</dd>
            </div>
          </dl>
        </section>

        <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4">
          <div className="flex items-center justify-between gap-space-3 pb-space-3 border-b border-outline-variant">
            <h2 className="font-title text-title-lg text-on-surface">Verification details</h2>
            <button
              type="button"
              aria-expanded={techOpen}
              onClick={() => setTechOpen((v) => !v)}
              className="inline-flex items-center gap-1 font-label text-label-md text-primary hover:underline"
            >
              <span>{techOpen ? 'Hide' : 'Expand'}</span>
              {techOpen ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            </button>
          </div>

          <p className="font-body text-body-sm text-on-surface-variant">{record.summary}</p>

          {techOpen && (
            <dl className="divide-y divide-outline-variant text-body-sm border-t border-outline-variant">
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Permit ID</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{record.permit_id ?? 'None issued'}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Provider ref</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{record.provider_ref ?? 'Unavailable'}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Capture ref</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{record.capture_ref ?? 'Unavailable'}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Mission version</dt>
                <dd className="font-mono text-mono-sm text-on-surface">v{record.mission_version}</dd>
              </div>
              {record.checkout_hash && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Checkout hash</dt>
                  <dd className="font-mono text-mono-sm text-on-surface break-all text-right">{record.checkout_hash}</dd>
                </div>
              )}
              <div className="py-space-2.5">
                <dt className="text-on-surface-variant mb-1">Recorded reason codes</dt>
                <dd className="space-y-1">
                  {record.reason_codes.length > 0 ? (
                    record.reason_codes.map((code) => (
                      <div key={code} className="text-body-sm text-on-surface">
                        {reasonCodeToPlainLanguage(code)}{' '}
                        <span className="font-mono text-mono-sm text-on-surface-variant">({code})</span>
                      </div>
                    ))
                  ) : (
                    <span className="text-on-surface-variant">None recorded</span>
                  )}
                </dd>
              </div>
            </dl>
          )}
          <p className="font-body text-body-sm text-on-surface-variant mt-auto pt-space-2">
            Secrets, HMAC tags, bearer tokens, and private keys are never exposed in consumer views.
          </p>
        </section>
      </div>

      <ExportEvidenceModal
        open={exportOpen}
        mode={mode}
        isAuthenticated={isAuthenticated}
        defaultFromDate={record.timestamp_iso.slice(0, 10)}
        defaultToDate={record.timestamp_iso.slice(0, 10)}
        availableRecords={[record]}
        filteredRecords={[record]}
        filters={{}}
        initialSelectedTxId={record.tx_id}
        onClose={() => setExportOpen(false)}
      />
    </div>
  );
};

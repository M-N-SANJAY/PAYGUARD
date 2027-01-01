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
import { cn } from '../utils/cn';
import type { ActivityRecord } from '../types/domain';

const LIVE_SYNC_META = {
  connected: { label: 'Live', dotClass: 'bg-restrained-teal' },
  reconnecting: { label: 'Reconnecting', dotClass: 'bg-warning animate-pulse' },
  disconnected: { label: 'Disconnected', dotClass: 'bg-outline' },
} as const;

export const TransactionDetailPage: React.FC = () => {
  const { txId } = useParams<{ txId: string }>();
  const { activity, mode, liveSyncStatus, isAuthenticated, addLookedUpActivity, updateActivityRecord } = useApp();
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
            {mode === 'live' && (
              <span
                role="status"
                aria-label={`Live activity status: ${LIVE_SYNC_META[liveSyncStatus].label}`}
                className="inline-flex items-center gap-1.5 px-space-2.5 py-space-1 rounded-sm border border-outline-variant bg-surface-container font-mono text-mono-sm text-on-surface-variant"
              >
                <span className={cn('w-2 h-2 rounded-full', LIVE_SYNC_META[liveSyncStatus].dotClass)} aria-hidden="true" />
                <span>{LIVE_SYNC_META[liveSyncStatus].label}</span>
              </span>
            )}
            {record.ap2_flow_mode === 'DIRECT' && <StatusBadge tone="neutral">AP2 HP</StatusBadge>}
            {record.ap2_flow_mode === 'AUTONOMOUS' && <StatusBadge tone="neutral">AP2 HNP</StatusBadge>}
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
            ? 'Outcome is unknown. KYNEX blocks blind retries until provider reconciliation resolves the state.'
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
                {record.ap2_flow_mode ? ` (${record.ap2_flow_mode === 'DIRECT' ? 'HP / DIRECT' : 'HNP / AUTONOMOUS'})` : ''}
              </dd>
            </div>
            {record.ap2_transaction_id && (
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">AP2 reference</dt>
                <dd className="font-mono text-mono-sm text-on-surface break-all text-right">{record.ap2_transaction_id}</dd>
              </div>
            )}
            {record.settlement_status && (
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Mock settlement</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{record.settlement_status}</dd>
              </div>
            )}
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
              {record.capability_grant_id && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Capability grant</dt>
                  <dd className="font-mono text-mono-sm text-on-surface">{record.capability_grant_id}</dd>
                </div>
              )}
              {record.provider_code && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Provider code</dt>
                  <dd className="font-mono text-mono-sm text-on-surface">{record.provider_code}</dd>
                </div>
              )}
              {record.ap2_context_id && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">AP2 context ID</dt>
                  <dd className="font-mono text-mono-sm text-on-surface break-all text-right">{record.ap2_context_id}</dd>
                </div>
              )}
              {record.ap2_task_id && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">AP2 task ID</dt>
                  <dd className="font-mono text-mono-sm text-on-surface break-all text-right">{record.ap2_task_id}</dd>
                </div>
              )}
              {record.payment_credential_ref && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Credential ref</dt>
                  <dd className="font-mono text-mono-sm text-on-surface break-all text-right">{record.payment_credential_ref}</dd>
                </div>
              )}
              {record.ap2_receipt_ref && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">AP2 receipt</dt>
                  <dd className="font-mono text-mono-sm text-on-surface break-all text-right">
                    {record.ap2_receipt_status ?? 'Recorded'} · {record.ap2_receipt_format ?? 'UNKNOWN'}
                    {record.ap2_receipt_sha256 ? ` · ${record.ap2_receipt_sha256.slice(0, 16)}…` : ''}
                  </dd>
                </div>
              )}
              {record.checkout_hash && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">Checkout hash</dt>
                  <dd className="font-mono text-mono-sm text-on-surface break-all text-right">{record.checkout_hash}</dd>
                </div>
              )}
              {record.ap2_verification_errors && record.ap2_verification_errors.length > 0 && (
                <div className="py-space-2.5">
                  <dt className="text-on-surface-variant mb-1">AP2 verification errors</dt>
                  <dd className="font-mono text-mono-sm text-critical">
                    {record.ap2_verification_errors.join(', ')}
                  </dd>
                </div>
              )}
              {record.ap2_artifacts && record.ap2_artifacts.length > 0 && (
                <div className="py-space-2.5">
                  <dt className="text-on-surface-variant mb-1">AP2 artifact hashes (SHA-256)</dt>
                  <dd className="space-y-1.5">
                    {record.ap2_artifacts.map((art) => (
                      <div key={`${art.role}-${art.sha256_hex}`} className="flex flex-col sm:flex-row sm:justify-between gap-1 text-mono-sm font-mono">
                        <span className="text-on-surface">{art.role}</span>
                        <span className="text-on-surface-variant break-all">
                          {art.sha256_hex.slice(0, 20)}… ({art.verification_result})
                        </span>
                      </div>
                    ))}
                  </dd>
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

      {record.lifecycle_events && record.lifecycle_events.length > 0 && (
        <section
          aria-labelledby="recorded-lifecycle-heading"
          className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4"
        >
          <div className="flex items-center justify-between gap-space-3 pb-space-3 border-b border-outline-variant">
            <h2 id="recorded-lifecycle-heading" className="font-title text-title-lg text-on-surface">
              Recorded lifecycle events
            </h2>
            <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
              {record.lifecycle_events.length} events
            </span>
          </div>
          <ol className="divide-y divide-outline-variant">
            {record.lifecycle_events.map((ev) => {
              const summaryParts: string[] = [];
              const d = ev.details;
              if (d) {
                if (typeof d.decision === 'string') summaryParts.push(`decision=${d.decision}`);
                if (typeof d.attempt_state === 'string') summaryParts.push(`state=${d.attempt_state}`);
                if (typeof d.permit_state === 'string') summaryParts.push(`permit=${d.permit_state}`);
                if (typeof d.provider_ref === 'string') summaryParts.push(`ref=${d.provider_ref}`);
                if (typeof d.capture_ref === 'string') summaryParts.push(`capture=${d.capture_ref}`);
                if (typeof d.status === 'string') summaryParts.push(`status=${d.status}`);
                if (Array.isArray(d.reason_codes) && d.reason_codes.length > 0) {
                  summaryParts.push(`reasons=${d.reason_codes.join(',')}`);
                }
              }
              return (
                <li
                  key={`${ev.sequence_number}-${ev.event_type}`}
                  className="py-space-3 grid grid-cols-1 md:grid-cols-[44px_1.4fr_0.9fr_1.6fr_1.1fr] gap-space-2 md:gap-space-4 items-center text-body-sm"
                >
                  <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">#{ev.sequence_number}</span>
                  <span className="font-mono text-mono-sm text-on-surface font-medium">{ev.event_type}</span>
                  <span className="font-label text-label-sm uppercase text-on-surface-variant">{ev.event_source}</span>
                  <span className="font-mono text-mono-sm text-on-surface-variant break-all">
                    {summaryParts.length > 0 ? summaryParts.join(' · ') : '—'}
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums md:text-right">
                    {formatTimestampIST(ev.occurred_at)}
                  </span>
                </li>
              );
            })}
          </ol>
        </section>
      )}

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

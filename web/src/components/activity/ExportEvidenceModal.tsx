import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  X,
  Download,
  CheckCircle2,
  AlertCircle,
  AlertTriangle,
  Loader2,
  ShieldAlert,
  FileJson,
  FileText,
} from 'lucide-react';
import { Button } from '../ui/Button';
import {
  EvidenceExportError,
  fetchEvidenceSummary,
  requestEvidenceExport,
  type EvidenceDryRunSummary,
} from '../../services/evidenceService';
import { formatMinorAmount } from '../../utils/money';
import type {
  ActivityRecord,
  AppMode,
  EvidenceExportManifestSummary,
  EvidenceExportScope,
} from '../../types/domain';

interface ExportEvidenceModalProps {
  open: boolean;
  mode?: AppMode;
  isAuthenticated?: boolean;
  defaultFromDate: string;
  defaultToDate: string;
  availableRecords: ActivityRecord[];
  filteredRecords: ActivityRecord[];
  filters: {
    search?: string;
    merchant?: string;
    assistant?: string;
    outcome?: string;
  };
  initialSelectedTxId?: string;
  onClose: () => void;
}

type ExportPhase = 'idle' | 'preparing' | 'ready' | 'partial' | 'empty' | 'error';

export const ExportEvidenceModal: React.FC<ExportEvidenceModalProps> = ({
  open,
  mode = 'live',
  isAuthenticated = true,
  defaultFromDate,
  defaultToDate,
  availableRecords,
  filteredRecords,
  filters,
  initialSelectedTxId,
  onClose,
}) => {
  const isFixturePreview = mode === 'dev_preview';
  const requiresLiveSignIn = mode === 'live' && !isAuthenticated;
  const exportBlockedByMode = isFixturePreview || requiresLiveSignIn;

  const [scope, setScope] = useState<EvidenceExportScope>('filtered');
  const [selectedTxId, setSelectedTxId] = useState<string>('');
  const [fromDate, setFromDate] = useState(defaultFromDate);
  const [toDate, setToDate] = useState(defaultToDate);
  const [phase, setPhase] = useState<ExportPhase>('idle');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [downloadUrl, setDownloadUrl] = useState<string | null>(null);
  const [manifest, setManifest] = useState<EvidenceExportManifestSummary | null>(null);
  const [liveSummary, setLiveSummary] = useState<EvidenceDryRunSummary | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (open) {
      setFromDate(defaultFromDate);
      setToDate(defaultToDate);
      const preferred =
        initialSelectedTxId ??
        filteredRecords[0]?.tx_id ??
        availableRecords[0]?.tx_id ??
        '';
      setSelectedTxId(preferred);
      if (initialSelectedTxId) {
        setScope('selected');
      } else if (mode === 'live' && filteredRecords.length === 0) {
        setScope('custom_range');
      } else {
        setScope('filtered');
      }
      setPhase('idle');
      setErrorMessage(null);
      setErrorCode(null);
      setManifest(null);
      setLiveSummary(null);
      if (downloadUrl) {
        URL.revokeObjectURL(downloadUrl);
        setDownloadUrl(null);
      }
    }
    return () => {
      abortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, defaultFromDate, defaultToDate, initialSelectedTxId, mode]);

  useEffect(() => {
    if (!open || exportBlockedByMode || scope === 'selected') {
      setLiveSummary(null);
      return;
    }
    let active = true;
    const controller = new AbortController();
    fetchEvidenceSummary(
      {
        scope,
        tx_ids: scope === 'filtered' && filteredRecords.length > 0 ? filteredRecords.map((r) => r.tx_id) : undefined,
        from_date: scope === 'custom_range' ? fromDate : defaultFromDate,
        to_date: scope === 'custom_range' ? toDate : defaultToDate,
        filters:
          scope === 'filtered'
            ? {
                search: filters.search || undefined,
                merchant: filters.merchant && filters.merchant !== 'all' ? filters.merchant : undefined,
                assistant: filters.assistant && filters.assistant !== 'all' ? filters.assistant : undefined,
                outcome: filters.outcome && filters.outcome !== 'all' ? filters.outcome : undefined,
              }
            : undefined,
      },
      controller.signal,
    )
      .then((summary) => {
        if (active) setLiveSummary(summary);
      })
      .catch(() => {
        if (active) setLiveSummary(null);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [open, exportBlockedByMode, scope, fromDate, toDate, defaultFromDate, defaultToDate, filteredRecords, filters.search, filters.merchant, filters.assistant, filters.outcome]);

  const selectedRecord = useMemo(
    () => availableRecords.find((r) => r.tx_id === selectedTxId),
    [availableRecords, selectedTxId],
  );

  const customRangeCount = useMemo(() => {
    if (!fromDate || !toDate || fromDate > toDate) return 0;
    return availableRecords.filter((r) => {
      const d = r.timestamp_iso.slice(0, 10);
      return d >= fromDate && d <= toDate;
    }).length;
  }, [availableRecords, fromDate, toDate]);

  const plannedCount =
    scope === 'selected'
      ? selectedRecord
        ? 1
        : 0
      : liveSummary !== null
        ? liveSummary.record_count
        : scope === 'filtered'
          ? filteredRecords.length
          : customRangeCount;

  const autoFormat: 'json' | 'ndjson' =
    scope !== 'selected' && liveSummary !== null
      ? liveSummary.format
      : plannedCount === 1
        ? 'json'
        : 'ndjson';
  const expectedFilename = useMemo(() => {
    if (autoFormat === 'json') {
      const rec = scope === 'selected' ? selectedRecord : filteredRecords[0];
      const id = rec?.permit_id ?? rec?.tx_id ?? 'PERMIT_ID';
      return `PAYGUARD_EVIDENCE_${id}.json`;
    }
    const start = (fromDate || 'START').replace(/-/g, '');
    const end = (toDate || 'END').replace(/-/g, '');
    return `PAYGUARD_EVIDENCE_${start}_${end}.ndjson`;
  }, [autoFormat, scope, selectedRecord, filteredRecords, fromDate, toDate]);

  if (!open) return null;

  const resetResult = () => {
    setPhase('idle');
    setErrorMessage(null);
    setErrorCode(null);
    setManifest(null);
    if (downloadUrl) {
      URL.revokeObjectURL(downloadUrl);
      setDownloadUrl(null);
    }
  };

  const handlePrepare = async () => {
    if (exportBlockedByMode) {
      return;
    }
    if (scope === 'custom_range') {
      if (!fromDate || !toDate) {
        setPhase('error');
        setErrorCode('VALIDATION');
        setErrorMessage('Select both a start date and an end date.');
        return;
      }
      if (fromDate > toDate) {
        setPhase('error');
        setErrorCode('VALIDATION');
        setErrorMessage('Start date must be on or before the end date.');
        return;
      }
    }
    if (scope === 'selected' && !selectedRecord) {
      setPhase('empty');
      setErrorMessage('Select a recorded payment attempt to export.');
      return;
    }
    if (scope === 'filtered' && filteredRecords.length === 0) {
      setPhase('empty');
      setErrorMessage('No recorded payment events match your current Activity filters.');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setPhase('preparing');
    setErrorMessage(null);
    setErrorCode(null);
    if (downloadUrl) {
      URL.revokeObjectURL(downloadUrl);
      setDownloadUrl(null);
    }

    try {
      const result = await requestEvidenceExport(
        {
          scope,
          permit_id: scope === 'selected' ? selectedRecord?.permit_id : undefined,
          tx_id: scope === 'selected' ? selectedRecord?.tx_id : undefined,
          tx_ids: scope === 'filtered' ? filteredRecords.map((r) => r.tx_id) : undefined,
          from_date: scope === 'custom_range' ? fromDate : defaultFromDate,
          to_date: scope === 'custom_range' ? toDate : defaultToDate,
          filters:
            scope === 'filtered'
              ? {
                  search: filters.search || undefined,
                  merchant:
                    filters.merchant && filters.merchant !== 'all' ? filters.merchant : undefined,
                  assistant:
                    filters.assistant && filters.assistant !== 'all'
                      ? filters.assistant
                      : undefined,
                  outcome:
                    filters.outcome && filters.outcome !== 'all' ? filters.outcome : undefined,
                }
              : undefined,
        },
        controller.signal,
      );

      const url = URL.createObjectURL(result.blob);
      setDownloadUrl(url);
      setManifest(result.summary);
      if (result.summary.completeness === 'PARTIAL') {
        setPhase('partial');
      } else {
        setPhase('ready');
      }
    } catch (err) {
      if (err instanceof EvidenceExportError) {
        if (err.code === 'EMPTY_RESULT') {
          setErrorCode(err.code);
          setErrorMessage(err.message);
          setPhase('empty');
          return;
        }
        setErrorCode(err.code);
        setErrorMessage(err.message);
      } else {
        setErrorCode('UNKNOWN');
        setErrorMessage('An unexpected error occurred while preparing the evidence export.');
      }
      setPhase('error');
    }
  };

  const busy = phase === 'preparing';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-on-surface/35 p-space-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-evidence-title"
    >
      <div className="w-full max-w-lg bg-surface-container border border-outline-variant rounded-lg overflow-hidden">
        <div className="px-space-6 py-space-4 border-b border-outline-variant bg-surface-container-low flex items-center justify-between gap-space-4">
          <div className="flex items-center gap-space-2">
            <Download className="w-4 h-4 text-primary" aria-hidden="true" />
            <h2 id="export-evidence-title" className="font-title text-title-lg text-on-surface">
              Export payment evidence
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close export panel"
            onClick={() => {
              abortRef.current?.abort();
              onClose();
            }}
            className="inline-flex items-center justify-center w-8 h-8 rounded text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-space-6 flex flex-col gap-space-4 max-h-[75vh] overflow-y-auto">
          <p className="font-body text-body-sm text-on-surface-variant">
            Download a verifiable record of AI payment activity, authorization decisions and available cryptographic receipts.
          </p>

          {isFixturePreview && (
            <div
              role="alert"
              className="rounded border border-warning/50 bg-warning-container/60 p-space-4 flex items-start gap-space-2 text-on-warning-container"
            >
              <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
              <div className="text-body-sm font-body space-y-1">
                <p className="font-medium">Development fixture preview cannot be exported</p>
                <p>
                  Sample fixture records are for UI inspection only and are not genuine persisted payment evidence. Switch to{' '}
                  <strong>Live gateway</strong> in{' '}
                  <Link to="/settings" className="underline">
                    Settings
                  </Link>{' '}
                  and sign in with your passkey to export verifiable VPEB records.
                </p>
              </div>
            </div>
          )}

          {requiresLiveSignIn && (
            <div
              role="alert"
              className="rounded border border-warning/50 bg-warning-container/60 p-space-4 flex items-start gap-space-2 text-on-warning-container"
            >
              <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
              <div className="text-body-sm font-body space-y-1">
                <p className="font-medium">Sign in required for evidence export</p>
                <p>
                  Live VPEB export requires an authenticated consumer passkey session.{' '}
                  <Link to="/auth" className="underline">
                    Sign in with passkey
                  </Link>{' '}
                  to export your persisted payment evidence.
                </p>
              </div>
            </div>
          )}

          {/* Scope selector */}
          <fieldset className="flex flex-col gap-space-2" disabled={busy || exportBlockedByMode}>
            <legend className="font-label text-label-md text-on-surface mb-space-1">
              Export scope
            </legend>

            <label className="flex items-start gap-space-3 p-space-3 rounded border border-outline-variant bg-surface-container-low cursor-pointer hover:border-primary/60">
              <input
                type="radio"
                name="export-scope"
                value="selected"
                checked={scope === 'selected'}
                onChange={() => {
                  setScope('selected');
                  resetResult();
                }}
                className="mt-1 text-primary focus:ring-primary"
              />
              <div className="min-w-0 flex-1">
                <span className="font-label text-label-md text-on-surface block">
                  Selected transaction
                </span>
                <span className="font-body text-body-sm text-on-surface-variant block">
                  Single verifiable JSON record (payguard.vpeb.v1)
                </span>
              </div>
            </label>

            <label className="flex items-start gap-space-3 p-space-3 rounded border border-outline-variant bg-surface-container-low cursor-pointer hover:border-primary/60">
              <input
                type="radio"
                name="export-scope"
                value="filtered"
                checked={scope === 'filtered'}
                onChange={() => {
                  setScope('filtered');
                  resetResult();
                }}
                className="mt-1 text-primary focus:ring-primary"
              />
              <div className="min-w-0 flex-1">
                <span className="font-label text-label-md text-on-surface block">
                  Current filtered Activity ({filteredRecords.length})
                </span>
                <span className="font-body text-body-sm text-on-surface-variant block">
                  Exports the records matching your active Activity filters
                </span>
              </div>
            </label>

            <label className="flex items-start gap-space-3 p-space-3 rounded border border-outline-variant bg-surface-container-low cursor-pointer hover:border-primary/60">
              <input
                type="radio"
                name="export-scope"
                value="custom_range"
                checked={scope === 'custom_range'}
                onChange={() => {
                  setScope('custom_range');
                  resetResult();
                }}
                className="mt-1 text-primary focus:ring-primary"
              />
              <div className="min-w-0 flex-1">
                <span className="font-label text-label-md text-on-surface block">
                  Custom date range
                </span>
                <span className="font-body text-body-sm text-on-surface-variant block">
                  Export all authorized records in a chosen UTC date window
                </span>
              </div>
            </label>
          </fieldset>

          {scope === 'selected' && (
            <div className="flex flex-col gap-space-1">
              <label htmlFor="export-tx-select" className="font-label text-label-md text-on-surface">
                Transaction
              </label>
              <select
                id="export-tx-select"
                value={selectedTxId}
                onChange={(e) => {
                  setSelectedTxId(e.target.value);
                  resetResult();
                }}
                disabled={busy || availableRecords.length === 0}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
              >
                {availableRecords.length === 0 ? (
                  <option value="">No transactions loaded</option>
                ) : (
                  availableRecords.map((r) => (
                    <option key={r.tx_id} value={r.tx_id}>
                      {r.merchant_name} — {formatMinorAmount(r.requested_amount_paise, r.currency)} ({r.permit_id ?? r.tx_id})
                    </option>
                  ))
                )}
              </select>
            </div>
          )}

          {scope === 'custom_range' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-space-3">
              <div className="flex flex-col gap-space-1">
                <label htmlFor="export-from-date" className="font-label text-label-md text-on-surface">
                  From date
                </label>
                <input
                  id="export-from-date"
                  type="date"
                  value={fromDate}
                  onChange={(e) => {
                    setFromDate(e.target.value);
                    resetResult();
                  }}
                  disabled={busy}
                  className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
                />
              </div>
              <div className="flex flex-col gap-space-1">
                <label htmlFor="export-to-date" className="font-label text-label-md text-on-surface">
                  To date
                </label>
                <input
                  id="export-to-date"
                  type="date"
                  value={toDate}
                  onChange={(e) => {
                    setToDate(e.target.value);
                    resetResult();
                  }}
                  disabled={busy}
                  className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
                />
              </div>
            </div>
          )}

          {/* Format & record count summary */}
          <div className="flex items-center justify-between gap-space-3 px-space-4 py-space-3 rounded border border-outline-variant bg-surface-container-low">
            <div className="flex items-center gap-space-2 min-w-0">
              {autoFormat === 'json' ? (
                <FileJson className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
              ) : (
                <FileText className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
              )}
              <div className="min-w-0">
                <p className="font-label text-label-md text-on-surface">
                  {plannedCount} {plannedCount === 1 ? 'record' : 'records'} ·{' '}
                  {autoFormat.toUpperCase()}
                </p>
                <p className="font-mono text-mono-sm text-on-surface-variant truncate">
                  {expectedFilename}
                </p>
              </div>
            </div>
            <span className="font-mono text-mono-sm text-on-surface-variant shrink-0">
              payguard.vpeb.v1
            </span>
          </div>

          <div className="bg-surface-container-low border border-outline-variant rounded p-space-4">
            <p className="font-label text-label-md text-on-surface mb-space-2">
              Evidence categories included
            </p>
            <ul className="font-body text-body-sm text-on-surface-variant space-y-1 list-disc list-inside">
              <li>Transaction identity, amounts (integer minor units) &amp; UTC timestamps</li>
              <li>Agent authority state &amp; authorization-time Mission policy snapshot</li>
              <li>Original AP2 mandates, disclosures &amp; receipts where available</li>
              <li>Deterministic Rules 1–10 evaluation results &amp; price-drift check</li>
              <li>Append-only lifecycle event chain &amp; RFC 8785 SHA-256 digest</li>
            </ul>
            <p className="font-body text-body-sm text-on-surface-variant mt-space-3 pt-space-2 border-t border-outline-variant">
              Excluded for security: private keys, HMAC tags, PINs, passwords, session tokens, and raw WebAuthn assertions.
            </p>
          </div>

          {/* Explicit UI States */}
          {phase === 'preparing' && (
            <div role="status" className="flex items-center gap-space-2 text-on-surface-variant font-body text-body-sm">
              <Loader2 className="w-4 h-4 animate-spin text-primary" aria-hidden="true" />
              <span>Preparing verifiable evidence export...</span>
            </div>
          )}

          {phase === 'ready' && downloadUrl && manifest && (
            <div className="bg-primary-container/50 border border-primary/40 rounded p-space-4 flex flex-col gap-space-3">
              <div className="flex items-start gap-space-2">
                <CheckCircle2 className="w-4 h-4 text-primary mt-0.5 shrink-0" aria-hidden="true" />
                <div className="min-w-0">
                  <p className="font-label text-label-lg text-on-primary-container">
                    Evidence export ready
                  </p>
                  <p className="font-mono text-mono-sm text-on-surface-variant mt-0.5 break-all">
                    {manifest.filename} ({Math.max(1, Math.round(manifest.size_bytes / 1024))} KB ·{' '}
                    {manifest.record_count} {manifest.record_count === 1 ? 'record' : 'records'} ·{' '}
                    {manifest.format.toUpperCase()} · {manifest.signing_status})
                  </p>
                </div>
              </div>
              <a
                href={downloadUrl}
                download={manifest.filename}
                className="inline-flex items-center justify-center gap-space-2 px-space-4 py-space-2 rounded bg-primary text-on-primary font-label text-label-lg hover:bg-on-primary-container transition-colors duration-state-change"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                <span>Download {manifest.format.toUpperCase()} evidence</span>
              </a>
            </div>
          )}

          {phase === 'partial' && downloadUrl && manifest && (
            <div
              role="status"
              className="bg-warning-container/60 border border-warning/50 rounded p-space-4 flex flex-col gap-space-3"
            >
              <div className="flex items-start gap-space-2 text-on-warning-container">
                <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
                <div className="space-y-1 min-w-0">
                  <p className="font-label text-label-lg">Partial evidence export ready</p>
                  <p className="font-body text-body-sm">
                    Some source artifacts are missing. This export contains all actually available records ({manifest.record_count} · {manifest.format.toUpperCase()} · {manifest.signing_status}).
                  </p>
                  {manifest.missing_categories.length > 0 && (
                    <p className="font-mono text-mono-sm break-all">
                      Missing categories: {manifest.missing_categories.join(', ')}
                    </p>
                  )}
                </div>
              </div>
              <a
                href={downloadUrl}
                download={manifest.filename}
                className="inline-flex items-center justify-center gap-space-2 px-space-4 py-space-2 rounded bg-primary text-on-primary font-label text-label-lg hover:bg-on-primary-container transition-colors duration-state-change"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                <span>Download available {manifest.format.toUpperCase()} evidence</span>
              </a>
            </div>
          )}

          {phase === 'empty' && (
            <div
              role="status"
              className="rounded border border-outline-variant bg-surface-container-low p-space-4 flex items-start gap-space-2 text-on-surface-variant"
            >
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
              <div className="text-body-sm font-body space-y-1">
                <p className="font-medium text-on-surface">No matching records</p>
                <p>
                  {errorMessage ??
                    'No payment evidence records matched your selected scope and filters.'}
                </p>
              </div>
            </div>
          )}

          {phase === 'error' && errorMessage && (
            <div
              role="alert"
              className={`rounded border p-space-4 flex items-start gap-space-2 ${
                errorCode === 'CAPABILITY_UNAVAILABLE'
                  ? 'bg-warning-container/60 border-warning/50 text-on-warning-container'
                  : 'bg-critical-container/60 border-critical/40 text-on-critical-container'
              }`}
            >
              {errorCode === 'CAPABILITY_UNAVAILABLE' ? (
                <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
              ) : (
                <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
              )}
              <div className="text-body-sm font-body space-y-1">
                <p className="font-medium">
                  {errorCode === 'CAPABILITY_UNAVAILABLE'
                    ? 'Evidence store unavailable'
                    : errorCode === 'INTEGRITY_CORRUPTED'
                      ? 'Evidence integrity check failed'
                      : 'Export failed'}
                </p>
                <p>{errorMessage}</p>
              </div>
            </div>
          )}
        </div>

        <div className="px-space-6 py-space-4 border-t border-outline-variant bg-surface-container-low flex flex-col-reverse sm:flex-row justify-end gap-space-3">
          <Button
            variant="secondary"
            onClick={() => {
              abortRef.current?.abort();
              onClose();
            }}
          >
            Close
          </Button>
          {phase !== 'ready' && phase !== 'partial' && (
            <Button variant="primary" onClick={handlePrepare} disabled={busy || exportBlockedByMode}>
              {busy ? 'Preparing...' : 'Prepare evidence export'}
            </Button>
          )}
        </div>
      </div>
    </div>
  );
};

import React, { useEffect, useRef, useState } from 'react';
import { X, FileArchive, CheckCircle2, AlertCircle, Loader2, ShieldAlert } from 'lucide-react';
import { Button } from '../ui/Button';
import { EvidenceExportError, requestEvidenceExport } from '../../services/evidenceService';
import type { EvidenceExportManifestSummary } from '../../types/domain';

interface ExportEvidenceModalProps {
  open: boolean;
  defaultFromDate: string;
  defaultToDate: string;
  filters: {
    search?: string;
    merchant?: string;
    assistant?: string;
    outcome?: string;
  };
  onClose: () => void;
}

type ExportPhase = 'idle' | 'preparing' | 'ready' | 'error';

export const ExportEvidenceModal: React.FC<ExportEvidenceModalProps> = ({
  open,
  defaultFromDate,
  defaultToDate,
  filters,
  onClose,
}) => {
  const [fromDate, setFromDate] = useState(defaultFromDate);
  const [toDate, setToDate] = useState(defaultToDate);
  const [phase, setPhase] = useState<ExportPhase>('idle');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [downloadUrl, setDownloadUrl] = useState<string | null>(null);
  const [manifest, setManifest] = useState<EvidenceExportManifestSummary | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (open) {
      setFromDate(defaultFromDate);
      setToDate(defaultToDate);
      setPhase('idle');
      setErrorMessage(null);
      setErrorCode(null);
      setManifest(null);
      if (downloadUrl) {
        URL.revokeObjectURL(downloadUrl);
        setDownloadUrl(null);
      }
    }
    return () => {
      abortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, defaultFromDate, defaultToDate]);

  if (!open) return null;

  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Kolkata';

  const handlePrepare = async () => {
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

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setPhase('preparing');
    setErrorMessage(null);
    setErrorCode(null);

    try {
      const result = await requestEvidenceExport(
        {
          from_date: fromDate,
          to_date: toDate,
          timezone,
          filters: {
            search: filters.search || undefined,
            merchant: filters.merchant && filters.merchant !== 'all' ? filters.merchant : undefined,
            assistant: filters.assistant && filters.assistant !== 'all' ? filters.assistant : undefined,
            outcome: filters.outcome && filters.outcome !== 'all' ? filters.outcome : undefined,
          },
        },
        controller.signal,
      );

      const url = URL.createObjectURL(result.blob);
      setDownloadUrl(url);
      setManifest(result.summary);
      setPhase('ready');
    } catch (err) {
      if (err instanceof EvidenceExportError) {
        setErrorCode(err.code);
        setErrorMessage(err.message);
      } else {
        setErrorCode('UNKNOWN');
        setErrorMessage('An unexpected error occurred while preparing the evidence package.');
      }
      setPhase('error');
    }
  };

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
            <FileArchive className="w-4 h-4 text-primary" aria-hidden="true" />
            <h2 id="export-evidence-title" className="font-title text-title-lg text-on-surface">
              Export evidence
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

        <div className="p-space-6 flex flex-col gap-space-4">
          <p className="font-body text-body-sm text-on-surface-variant">
            Prepare a server-generated ZIP archive of your permitted payment records for bank or merchant disputes. Checksums and verification manifests are generated strictly server-side.
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-space-3">
            <div className="flex flex-col gap-space-1">
              <label htmlFor="export-from-date" className="font-label text-label-md text-on-surface">
                From date
              </label>
              <input
                id="export-from-date"
                type="date"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
                disabled={phase === 'preparing'}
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
                onChange={(e) => setToDate(e.target.value)}
                disabled={phase === 'preparing'}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
              />
            </div>
          </div>

          <div className="bg-surface-container-low border border-outline-variant rounded p-space-4">
            <p className="font-label text-label-md text-on-surface mb-space-2">
              Package contents (ZIP)
            </p>
            <ul className="font-mono text-mono-sm text-on-surface-variant space-y-1">
              <li>evidence-report.pdf — chronological summary report</li>
              <li>activity.json — structured payment &amp; rule records</li>
              <li>manifest.json — range ({timezone}), filters &amp; schema</li>
              <li>checksums.sha256 — server-generated SHA-256 digests</li>
              <li>receipts/ — signed artifacts where available</li>
            </ul>
            <p className="font-body text-body-sm text-on-surface-variant mt-space-3 pt-space-2 border-t border-outline-variant">
              Excluded for your privacy: passwords, PINs, session tokens, private keys, and WebAuthn assertions.
            </p>
          </div>

          {phase === 'preparing' && (
            <div role="status" className="flex items-center gap-space-2 text-on-surface-variant font-body text-body-sm">
              <Loader2 className="w-4 h-4 animate-spin text-primary" aria-hidden="true" />
              <span>Preparing server-verified evidence package...</span>
            </div>
          )}

          {phase === 'ready' && downloadUrl && manifest && (
            <div className="bg-primary-container/50 border border-primary/40 rounded p-space-4 flex flex-col gap-space-3">
              <div className="flex items-start gap-space-2">
                <CheckCircle2 className="w-4 h-4 text-primary mt-0.5 shrink-0" aria-hidden="true" />
                <div>
                  <p className="font-label text-label-lg text-on-primary-container">Evidence package ready</p>
                  <p className="font-mono text-mono-sm text-on-surface-variant mt-0.5">
                    {manifest.filename} ({Math.max(1, Math.round(manifest.size_bytes / 1024))} KB)
                    {manifest.record_count !== undefined ? ` · ${manifest.record_count} records` : ''}
                  </p>
                </div>
              </div>
              <a
                href={downloadUrl}
                download={manifest.filename}
                className="inline-flex items-center justify-center gap-space-2 px-space-4 py-space-2 rounded bg-primary text-on-primary font-label text-label-lg hover:bg-on-primary-container transition-colors duration-state-change"
              >
                <FileArchive className="w-4 h-4" aria-hidden="true" />
                <span>Download ZIP package</span>
              </a>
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
                    ? 'Backend export endpoint not available'
                    : errorCode === 'EMPTY_RESULT'
                      ? 'No records in selected range'
                      : 'Unable to prepare evidence package'}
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
          {phase !== 'ready' && (
            <Button variant="primary" onClick={handlePrepare} disabled={phase === 'preparing'}>
              {phase === 'preparing' ? 'Preparing...' : 'Prepare evidence package'}
            </Button>
          )}
        </div>
      </div>
    </div>
  );
};

import type { EvidenceExportManifestSummary, EvidenceExportRequest } from '../types/domain';
import { getSessionToken } from './apiClient';

export type EvidenceExportErrorCode =
  | 'CAPABILITY_UNAVAILABLE'
  | 'EMPTY_RESULT'
  | 'UNAUTHORIZED'
  | 'NETWORK_ERROR'
  | 'INTERRUPTED'
  | 'SERVER_ERROR';

export class EvidenceExportError extends Error {
  readonly code: EvidenceExportErrorCode;
  readonly status: number;

  constructor(code: EvidenceExportErrorCode, status: number, message: string) {
    super(message);
    this.name = 'EvidenceExportError';
    this.code = code;
    this.status = status;
  }
}

export interface EvidenceExportDownloadResult {
  blob: Blob;
  summary: EvidenceExportManifestSummary;
}

/**
 * Calls the authoritative backend endpoint POST /v1/evidence/export.
 * NEVER manufactures client-side ZIP archives, PDFs, or SHA-256 checksums.
 */
export async function requestEvidenceExport(
  payload: EvidenceExportRequest,
  signal?: AbortSignal,
): Promise<EvidenceExportDownloadResult> {
  const token = getSessionToken();
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let response: Response;
  try {
    response = await fetch('/v1/evidence/export', {
      method: 'POST',
      headers,
      credentials: 'omit',
      body: JSON.stringify(payload),
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new EvidenceExportError('INTERRUPTED', 0, 'Evidence package download was interrupted.');
    }
    throw new EvidenceExportError(
      'NETWORK_ERROR',
      0,
      'Could not reach the PAYGUARD server to prepare the evidence package.',
    );
  }

  if (response.status === 404 || response.status === 405 || response.status === 501) {
    throw new EvidenceExportError(
      'CAPABILITY_UNAVAILABLE',
      response.status,
      'Server-side evidence export (POST /v1/evidence/export) is not yet available on this gateway. PAYGUARD does not generate unverified client-side evidence packages.',
    );
  }
  if (response.status === 401 || response.status === 403) {
    throw new EvidenceExportError(
      'UNAUTHORIZED',
      response.status,
      'Your session is not authorized to export payment evidence. Please sign in again.',
    );
  }
  if (response.status === 204) {
    throw new EvidenceExportError(
      'EMPTY_RESULT',
      204,
      'No recorded payment events matched your selected date range and filters.',
    );
  }
  if (!response.ok) {
    throw new EvidenceExportError(
      'SERVER_ERROR',
      response.status,
      `Server could not prepare the evidence package (HTTP ${response.status}).`,
    );
  }

  let blob: Blob;
  try {
    blob = await response.blob();
  } catch {
    throw new EvidenceExportError(
      'INTERRUPTED',
      response.status,
      'The download was interrupted before the evidence package finished transferring.',
    );
  }

  if (blob.size === 0) {
    throw new EvidenceExportError(
      'EMPTY_RESULT',
      response.status,
      'No recorded payment events matched your selected date range and filters.',
    );
  }

  const disposition = response.headers.get('Content-Disposition') ?? '';
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const filename = match?.[1] ?? `payguard-evidence-${payload.from_date}-to-${payload.to_date}.zip`;
  const countHdr = response.headers.get('X-Payguard-Record-Count');
  const recordCount = countHdr ? Number.parseInt(countHdr, 10) : undefined;

  return {
    blob,
    summary: {
      filename,
      size_bytes: blob.size,
      record_count: Number.isFinite(recordCount) ? recordCount : undefined,
      generated_at: response.headers.get('X-Payguard-Export-Timestamp') ?? undefined,
    },
  };
}

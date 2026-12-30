import type { EvidenceExportManifestSummary, EvidenceExportRequest } from '../types/domain';
import { getSessionToken } from './apiClient';

export type EvidenceExportErrorCode =
  | 'CAPABILITY_UNAVAILABLE'
  | 'EMPTY_RESULT'
  | 'UNAUTHORIZED'
  | 'INTEGRITY_CORRUPTED'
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

export interface EvidenceDryRunSummary {
  schema_version: string;
  record_count: number;
  format: 'json' | 'ndjson';
  completeness_summary: 'COMPLETE' | 'PARTIAL' | 'PENDING';
  missing_categories: string[];
  signing_status: 'HASH_ONLY' | 'ED25519_SIGNED';
}

function buildAuthHeaders(): Record<string, string> {
  const token = getSessionToken();
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function buildExportQuery(payload: EvidenceExportRequest): URLSearchParams {
  const params = new URLSearchParams();
  if (payload.scope === 'selected') {
    if (payload.permit_id) params.set('permit_id', payload.permit_id);
    if (payload.tx_id) params.set('tx_id', payload.tx_id);
  }
  if (payload.scope === 'filtered' && payload.tx_ids && payload.tx_ids.length > 0) {
    params.set('tx_ids', payload.tx_ids.join(','));
  }
  if (payload.from_date) params.set('from', payload.from_date);
  if (payload.to_date) params.set('to', payload.to_date);
  if (payload.filters?.search) params.set('search', payload.filters.search);
  if (payload.filters?.merchant && payload.filters.merchant !== 'all') {
    params.set('merchant', payload.filters.merchant);
  }
  if (payload.filters?.assistant && payload.filters.assistant !== 'all') {
    params.set('assistant', payload.filters.assistant);
  }
  if (payload.filters?.outcome && payload.filters.outcome !== 'all') {
    params.set('outcome', payload.filters.outcome);
  }
  return params;
}

function resolveEndpoint(payload: EvidenceExportRequest): string {
  if (payload.scope === 'selected') {
    if (payload.permit_id) {
      return `/v1/permits/${encodeURIComponent(payload.permit_id)}/evidence`;
    }
    if (payload.tx_id) {
      return `/v1/payments/${encodeURIComponent(payload.tx_id)}/evidence`;
    }
  }
  const qs = buildExportQuery(payload).toString();
  return qs ? `/v1/evidence/export?${qs}` : '/v1/evidence/export';
}

function parseCompleteness(raw: string | null): 'COMPLETE' | 'PARTIAL' | 'PENDING' {
  const norm = (raw ?? '').toUpperCase();
  if (norm === 'PARTIAL') return 'PARTIAL';
  if (norm === 'PENDING') return 'PENDING';
  return 'COMPLETE';
}

function parseSigningStatus(raw: string | null): 'HASH_ONLY' | 'ED25519_SIGNED' {
  return (raw ?? '').toUpperCase() === 'ED25519_SIGNED' ? 'ED25519_SIGNED' : 'HASH_ONLY';
}

/**
 * Fetches record count and completeness summary for a filter/date range without downloading.
 */
export async function fetchEvidenceSummary(
  payload: EvidenceExportRequest,
  signal?: AbortSignal,
): Promise<EvidenceDryRunSummary> {
  const params = buildExportQuery(payload);
  params.set('dry_run', 'true');
  const response = await fetch(`/v1/evidence/export?${params.toString()}`, {
    method: 'GET',
    headers: buildAuthHeaders(),
    credentials: 'omit',
    signal,
  });
  if (!response.ok) {
    throw new EvidenceExportError(
      response.status === 401 || response.status === 403 ? 'UNAUTHORIZED' : 'SERVER_ERROR',
      response.status,
      `Unable to preview export count (HTTP ${response.status}).`,
    );
  }
  return (await response.json()) as EvidenceDryRunSummary;
}

/**
 * Calls the authoritative backend VPEB endpoints:
 * - Single permit: `GET /v1/permits/{permit_id}/evidence` (or `/v1/payments/{tx_id}/evidence`)
 * - Filtered / date-range: `GET /v1/evidence/export?...`
 *
 * NEVER manufactures client-side evidence bundles, digests, or signatures.
 */
export async function requestEvidenceExport(
  payload: EvidenceExportRequest,
  signal?: AbortSignal,
): Promise<EvidenceExportDownloadResult> {
  const url = resolveEndpoint(payload);

  let response: Response;
  try {
    response = await fetch(url, {
      method: 'GET',
      headers: buildAuthHeaders(),
      credentials: 'omit',
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new EvidenceExportError('INTERRUPTED', 0, 'Evidence export was interrupted.');
    }
    throw new EvidenceExportError(
      'NETWORK_ERROR',
      0,
      'Could not reach the PAYGUARD server to prepare the payment evidence export.',
    );
  }

  if (response.status === 501) {
    let message =
      'Durable evidence storage is not configured on this gateway. Connect PAYGUARD to PostgreSQL (PAYGUARD_DATABASE_URL) with migration 0006_vpeb_evidence applied.';
    try {
      const parsed = (await response.json()) as { message?: string };
      if (parsed.message) message = parsed.message;
    } catch {
      // Keep default message
    }
    throw new EvidenceExportError('CAPABILITY_UNAVAILABLE', response.status, message);
  }
  if (response.status === 503) {
    let errCode = '';
    let message = 'PostgreSQL is temporarily unavailable.';
    try {
      const parsed = (await response.json()) as { error_code?: string; message?: string };
      if (parsed.error_code) errCode = parsed.error_code;
      if (parsed.message) message = parsed.message;
    } catch {
      // Keep default message
    }
    if (errCode === 'EVIDENCE_STORE_SCHEMA_MISSING') {
      throw new EvidenceExportError('CAPABILITY_UNAVAILABLE', 503, message);
    }
    throw new EvidenceExportError('SERVER_ERROR', 503, message);
  }
  if (response.status === 404) {
    throw new EvidenceExportError(
      'EMPTY_RESULT',
      404,
      'No matching payment evidence record was found for this selection.',
    );
  }
  if (response.status === 401 || response.status === 403) {
    throw new EvidenceExportError(
      'UNAUTHORIZED',
      response.status,
      'Your session is not authorized to export this payment evidence. Please sign in again.',
    );
  }
  if (response.status === 409) {
    throw new EvidenceExportError(
      'INTEGRITY_CORRUPTED',
      409,
      'Integrity verification failed on the stored evidence record. Export was refused to prevent serving altered data.',
    );
  }
  if (response.status === 204) {
    throw new EvidenceExportError(
      'EMPTY_RESULT',
      204,
      'No recorded payment events matched your selected scope and filters.',
    );
  }
  if (!response.ok) {
    throw new EvidenceExportError(
      'SERVER_ERROR',
      response.status,
      `Server could not prepare the payment evidence export (HTTP ${response.status}).`,
    );
  }

  let blob: Blob;
  try {
    blob = await response.blob();
  } catch {
    throw new EvidenceExportError(
      'INTERRUPTED',
      response.status,
      'The download was interrupted before the evidence file finished transferring.',
    );
  }

  if (blob.size === 0) {
    throw new EvidenceExportError(
      'EMPTY_RESULT',
      response.status,
      'No recorded payment events matched your selected scope and filters.',
    );
  }

  const contentType = response.headers.get('Content-Type') ?? 'application/json';
  const formatHdr = (response.headers.get('X-Payguard-Export-Format') ?? '').toLowerCase();
  const format: 'json' | 'ndjson' =
    formatHdr === 'ndjson' || contentType.includes('ndjson') ? 'ndjson' : 'json';

  const countHdr = response.headers.get('X-Payguard-Record-Count');
  let recordCount = countHdr ? Number.parseInt(countHdr, 10) : 1;
  if (!Number.isFinite(recordCount) || recordCount < 1) {
    recordCount = format === 'ndjson' ? 2 : 1;
  }

  const schemaVersion = response.headers.get('X-Payguard-Evidence-Schema') ?? 'payguard.vpeb.v1';
  let completeness = parseCompleteness(response.headers.get('X-Payguard-Completeness-Summary'));
  const missingHdr = response.headers.get('X-Payguard-Missing-Categories') ?? '';
  let missingCategories = missingHdr
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  let signingStatus = parseSigningStatus(response.headers.get('X-Payguard-Signing-Status'));

  // For single JSON bundles, inspect embedded completeness & signing status if headers were omitted.
  if (format === 'json' && (!response.headers.get('X-Payguard-Completeness-Summary') || !response.headers.get('X-Payguard-Signing-Status'))) {
    try {
      const parsed = JSON.parse(await blob.text()) as {
        evidence?: {
          completeness?: {
            status?: string;
            missing_artifacts?: Array<{ category?: string }>;
          };
        };
        integrity?: { signing_status?: string };
      };
      if (parsed.evidence?.completeness?.status) {
        completeness = parseCompleteness(parsed.evidence.completeness.status);
      }
      if (missingCategories.length === 0 && Array.isArray(parsed.evidence?.completeness?.missing_artifacts)) {
        missingCategories = parsed.evidence.completeness.missing_artifacts
          .map((m) => m.category ?? '')
          .filter(Boolean);
      }
      if (parsed.integrity?.signing_status) {
        signingStatus = parseSigningStatus(parsed.integrity.signing_status);
      }
    } catch {
      // Leave header-derived defaults intact.
    }
  }

  const disposition = response.headers.get('Content-Disposition') ?? '';
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const startPart = (payload.from_date ?? 'START').replace(/-/g, '');
  const endPart = (payload.to_date ?? 'END').replace(/-/g, '');
  const idPart = payload.permit_id ?? payload.tx_id ?? 'RECORD';
  const fallbackName =
    format === 'json'
      ? `PAYGUARD_EVIDENCE_${idPart}.json`
      : `PAYGUARD_EVIDENCE_${startPart}_${endPart}.ndjson`;

  return {
    blob,
    summary: {
      filename: match?.[1] ?? fallbackName,
      format,
      content_type: contentType,
      schema_version: schemaVersion,
      size_bytes: blob.size,
      record_count: recordCount,
      completeness,
      missing_categories: missingCategories,
      signing_status: signingStatus,
      generated_at: response.headers.get('X-Payguard-Export-Timestamp') ?? undefined,
    },
  };
}

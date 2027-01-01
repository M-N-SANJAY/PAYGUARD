import type { AP2ArtifactRefView, PaymentLifecycleEventView } from './api';

export type AppMode = 'live' | 'dev_preview';

export type LiveSyncStatus = 'connected' | 'reconnecting' | 'disconnected';

export type ActivityOutcome =
  | 'awaiting'
  | 'completed'
  | 'cancelled'
  | 'blocked'
  | 'failed';

export type PermitStageKey =
  | 'Issued'
  | 'SentToProvider'
  | 'AuthorizedAtProvider'
  | 'Captured';

export type StageStatus = 'completed' | 'active' | 'upcoming' | 'blocked';

export interface PermitStageItem {
  key: PermitStageKey;
  label: string;
  description: string;
  status: StageStatus;
  timestamp?: string;
  note?: string;
}

export interface ActivityRecord {
  tx_id: string;
  reference: string;
  merchant_id: string;
  merchant_name: string;
  merchant_domain: string;
  merchant_trusted: boolean;
  payee_id: string;
  agent_id: string;
  agent_name: string;
  mission_id: string;
  mission_name: string;
  mission_version: number;
  currency: string;
  quoted_amount_paise?: number;
  requested_amount_paise: number;
  checkout_hash: string;
  decision: 'ALLOW' | 'ASK_USER' | 'BLOCK';
  outcome: ActivityOutcome;
  backend_state: string;
  permit_id?: string;
  permit_state?: string;
  provider_ref?: string;
  capture_ref?: string;
  /** True ONLY when the trusted backend explicitly permits single-use step-up approval. */
  allow_step_up_approval: boolean;
  /** True only when provider explicitly confirmed funds were NOT deducted. */
  provider_confirmed_no_debit: boolean;
  /** Plain-language summary explaining why KYNEX intervened or completed. */
  summary: string;
  reason_codes: string[];
  ap2_status?: 'VERIFIED' | 'FAILED' | 'NOT_PRESENT';
  ap2_flow_mode?: 'DIRECT' | 'AUTONOMOUS' | string;
  ap2_verification_status?: string;
  ap2_verification_errors?: string[];
  ap2_transaction_id?: string;
  ap2_closed_leaf_hash?: string;
  ap2_context_id?: string;
  ap2_task_id?: string;
  payment_credential_ref?: string;
  ap2_receipt_ref?: string;
  ap2_receipt_status?: string;
  ap2_receipt_format?: string;
  ap2_receipt_sha256?: string;
  ap2_artifacts?: AP2ArtifactRefView[];
  capability_grant_id?: string;
  provider_code?: string;
  settlement_status?: string;
  lifecycle_events?: PaymentLifecycleEventView[];
  drift_threshold_bps?: number;
  mission_remaining_paise?: number;
  mission_budget_paise?: number;
  timestamp_iso: string;
  permit_timestamps?: Partial<Record<PermitStageKey, string>>;
  is_fixture: boolean;
  /** Human-readable difference between AI requested and checkout order for hard blocks. */
  mismatch_ai_summary?: string;
  mismatch_checkout_summary?: string;
  mismatch_verification_summary?: string;
}

export interface AssistantSummary {
  agent_id: string;
  display_name: string;
  registration_status: 'REGISTERED' | 'UNREGISTERED';
  authority_status: 'ACTIVE' | 'REVOKED' | 'NONE';
  associated_mission_ids: string[];
  associated_mission_names: string[];
  last_activity_iso?: string;
  last_activity_summary?: string;
  key_id?: string;
  is_fixture: boolean;
}

export interface TrustedMerchantSummary {
  merchant_id: string;
  display_name: string;
  canonical_domain: string;
  allowed_subdomains: string[];
  registered_payee_id: string;
  verification_status: 'VERIFIED' | 'PENDING' | 'UNTRUSTED' | 'REVOKED';
  associated_mission_ids: string[];
  associated_mission_names: string[];
  last_tx_iso?: string;
  is_fixture: boolean;
}

export type EvidenceExportScope = 'selected' | 'filtered' | 'custom_range';

export interface EvidenceExportRequest {
  scope: EvidenceExportScope;
  permit_id?: string;
  tx_id?: string;
  tx_ids?: string[];
  from_date?: string;
  to_date?: string;
  filters?: {
    search?: string;
    merchant?: string;
    assistant?: string;
    outcome?: string;
  };
}

export interface EvidenceExportManifestSummary {
  filename: string;
  format: 'json' | 'ndjson';
  content_type: string;
  schema_version: string;
  size_bytes: number;
  record_count: number;
  completeness: 'COMPLETE' | 'PARTIAL' | 'PENDING';
  missing_categories: string[];
  signing_status: 'HASH_ONLY' | 'ED25519_SIGNED';
  generated_at?: string;
}

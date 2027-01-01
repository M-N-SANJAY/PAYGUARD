// Exact mirrors of KYNEX Go gateway DTOs (never includes admin-only or secret fields).

export interface ApiErrorBody {
  error_code: string;
  message: string;
  decision?: string;
  permit_issued?: boolean;
  settlement_status?: string;
}

export interface MissionView {
  mission_id: string;
  owner_user_id: string;
  agent_id: string;
  purpose: string;
  current_version: number;
  current_digest_hex: string;
  approved: boolean;
  approved_at?: string;
  status: 'DRAFT' | 'ACTIVE' | 'PAUSED' | 'REVOKED' | 'EXPIRED' | string;
  currency: string;
  max_item_price_paise: number;
  max_total_paise: number;
  spent_paise: number;
  held_paise: number;
  max_qty_per_tx: number;
  max_total_qty: number;
  qty_bought: number;
  qty_held: number;
  verified_merchants_only: boolean;
  first_time_merchant_requires_approval: boolean;
  max_price_drift_bps: number;
  fee_policy: string;
  velocity_window_secs: number;
  velocity_ask_after: number;
  velocity_block_after: number;
  valid_from: string;
  expires_at: string;
  permit_ttl_secs: number;
  require_ap2_evidence: boolean;
  require_seller_quote: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateMissionPayload {
  mission_id: string;
  agent_id: string;
  purpose: string;
  currency: string;
  max_item_price_paise: number;
  max_total_paise: number;
  max_qty_per_tx: number;
  max_total_qty: number;
  verified_merchants_only?: boolean;
  first_time_merchant_requires_approval?: boolean;
  max_price_drift_bps?: number;
  fee_policy?: string;
  velocity_window_secs?: number;
  velocity_ask_after?: number;
  velocity_block_after?: number;
  expires_in_seconds?: number;
  permit_ttl_secs?: number;
  require_ap2_evidence?: boolean;
  require_seller_quote?: boolean;
}

export interface ModifyMissionPayload {
  purpose?: string;
  max_item_price_paise?: number;
  max_total_paise?: number;
  max_qty_per_tx?: number;
  max_total_qty?: number;
  verified_merchants_only?: boolean;
  first_time_merchant_requires_approval?: boolean;
  max_price_drift_bps?: number;
  fee_policy?: string;
  expires_at_unix_ts?: number;
  permit_ttl_secs?: number;
  require_ap2_evidence?: boolean;
  require_seller_quote?: boolean;
}

export interface ApproveMissionPayload {
  expected_version: number;
  expected_digest_hex: string;
}

export interface CreateTxApprovalPayload {
  tx_id: string;
  checkout_hash: string;
  merchant_id: string;
  payee_id: string;
  amount_paise: number;
  currency: string;
  expires_in_seconds?: number;
}

export interface ApprovalView {
  approval_id: string;
  mission_id: string;
  mission_version: number;
  mission_digest_hex: string;
  tx_id: string;
  checkout_hash: string;
  merchant_id: string;
  payee_id: string;
  amount_paise: number;
  currency: string;
  issued_at: string;
  expires_at: string;
  consumed_at?: string;
  voided_at?: string;
}

export interface AP2ArtifactRefView {
  role: string;
  media_type: string;
  serialization: string;
  sha256_hex: string;
  sha256_b64url: string;
  verification_result: string;
}

export interface PaymentLifecycleEventView {
  sequence_number: number;
  event_type: string;
  occurred_at: string;
  event_source: string;
  details?: Record<string, unknown>;
}

export interface PaymentAttemptView {
  attempt_id: string;
  tx_id: string;
  agent_id: string;
  agent_name?: string;
  mission_id: string;
  mission_purpose?: string;
  mission_owner_user_id: string;
  mission_version: number;
  merchant_id: string;
  merchant_name?: string;
  merchant_domain?: string;
  merchant_verification_status?: string;
  payee_id: string;
  checkout_hash?: string;
  quoted_amount_paise?: number;
  amount_paise: number;
  quantity: number;
  currency: string;
  decision: 'ALLOW' | 'ASK_USER' | 'BLOCK' | string;
  state: string;
  reason_codes: string[];
  ap2_verified?: boolean;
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
  permit_id?: string;
  permit_state?: string;
  provider_ref?: string;
  capture_ref?: string;
  provider_code?: string;
  settlement_status?: string;
  provider_idempotency_key?: string;
  capture_idempotency_key?: string;
  lifecycle_events?: PaymentLifecycleEventView[];
  created_at: string;
  updated_at: string;
}

export interface ConsumerMerchantView {
  merchant_id: string;
  display_name: string;
  canonical_domain: string;
  allowed_subdomains: string[];
  registered_payee_id: string;
  verification_status: 'VERIFIED' | 'UNVERIFIED' | 'FLAGGED_LOOKALIKE' | 'PENDING' | 'REVOKED' | string;
  status: string;
  associated_mission_ids: string[];
  associated_mission_names: string[];
  last_tx_at?: string;
}

export interface ConsumerCapabilityGrantView {
  grant_id: string;
  mission_id: string;
  scope: string;
  revoked: boolean;
  revoked_at?: string;
  expires_at?: string;
}

export interface ConsumerAgentView {
  agent_id: string;
  display_name: string;
  registration_status: 'REGISTERED' | 'UNREGISTERED' | string;
  authority_status: 'ACTIVE' | 'REVOKED' | 'NONE' | string;
  require_ed25519: boolean;
  associated_mission_ids: string[];
  associated_mission_names: string[];
  capability_grants: ConsumerCapabilityGrantView[];
  last_activity_at?: string;
}

export interface UserSummary {
  id: string;
  username: string;
  display_name: string;
  status?: string;
}

export interface SessionView {
  session_id: string;
  user_id: string;
  username: string;
  display_name: string;
  auth_method: string;
  created_at: string;
  expires_at: string;
  revoked_at?: string;
}

export interface EnrollmentStatusResponse {
  initialized: boolean;
  registration_open: boolean;
  rp_id: string;
}

export interface WebAuthnCredentialRecord {
  id: string;
  user_id: string;
  sign_count?: number;
  transports?: string[];
  created_at: string;
  last_used_at?: string;
  revoked_at?: string;
  revoke_reason?: string;
}

export interface WebAuthnBeginResponse {
  challenge_id: string;
  options: Record<string, unknown>;
}

export interface WebAuthnFinishResponse {
  user: UserSummary;
  credential_id: string;
  session: SessionView;
  session_token: string;
  auth_scheme: 'Bearer' | string;
}

export interface WebAuthnAddPasskeyResponse {
  user: UserSummary;
  credential_id: string;
  session: SessionView;
  auth_scheme: 'Bearer' | string;
}

export interface GatewayHealth {
  gateway_status: string;
  database_status?: string;
  evidence_store_status?: string;
  evidence_store_backend?: string;
  worker_status?: string;
  risk_status?: string;
  risk?: RiskHealth;
}

export interface RiskHealth {
  enabled: boolean;
  status: 'ok' | 'degraded' | 'unavailable' | 'disabled' | string;
  tms_reachable?: boolean;
  nats_connected?: boolean;
  circuit_state?: string;
  policy_version?: string;
  contract_version?: string;
  last_error?: string;
}

export interface CapabilityGrantView {
  grant_id: string;
  agent_id: string;
  mission_id: string;
  scope: string;
  revoked: boolean;
  revoked_at?: string;
  revoke_reason?: string;
  expires_at?: string;
}

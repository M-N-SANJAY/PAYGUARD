import type { PaymentAttemptView } from '../types/api';
import type { ActivityOutcome, ActivityRecord, PermitStageItem, PermitStageKey } from '../types/domain';

export function formatTimestampIST(iso?: string): string {
  if (!iso) return 'Unavailable';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'Asia/Kolkata',
  }).format(d) + ' IST';
}

export function formatShortTimeIST(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat('en-IN', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'Asia/Kolkata',
  }).format(d);
}

export function formatIsoDateIST(iso?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return new Intl.DateTimeFormat('en-CA', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    timeZone: 'Asia/Kolkata',
  }).format(d);
}

export function todayIsoDateIST(): string {
  return formatIsoDateIST(new Date().toISOString());
}

export function daysAgoIsoDateIST(days: number): string {
  return formatIsoDateIST(new Date(Date.now() - days * 86400 * 1000).toISOString());
}

export function formatDateOnly(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat('en-IN', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'Asia/Kolkata',
  }).format(d);
}

export function reasonCodeToPlainLanguage(code: string): string {
  const map: Record<string, string> = {
    PRICE_DRIFT_EXCEEDED: 'Checkout total exceeded your Mission price-drift threshold.',
    UNIT_PRICE_EXCEEDED: 'An item price exceeded your Mission per-item limit.',
    TOTAL_BUDGET_EXCEEDED: 'Payment exceeded the maximum total allowed for this Mission.',
    CUMULATIVE_BUDGET_EXCEEDED: 'Payment would exceed your remaining Mission budget.',
    QUANTITY_EXCEEDED: 'Requested quantity exceeded your Mission limit.',
    FIRST_TIME_MERCHANT: 'This merchant has not been paid under this Mission before.',
    UNVERIFIED_MERCHANT: 'Merchant could not be verified as a trusted merchant.',
    PAYEE_SUBSTITUTION_DETECTED: 'The payment destination did not match the registered merchant payee.',
    SELLER_QUOTE_MISMATCH: 'The checkout details did not match the signed merchant quote.',
    SELLER_QUOTE_EXPIRED: 'The merchant quote expired before authorization.',
    MERCHANT_KEY_REVOKED: 'The merchant signing key is revoked.',
    AP2_VERIFICATION_FAILED: 'Signed order verification failed.',
    AP2_MANDATE_ALREADY_CONSUMED: 'This signed order mandate was already used.',
    MISSION_REVOKED: 'The Mission was revoked.',
    MISSION_EXPIRED: 'The Mission validity window has ended.',
    MISSION_VERSION_MISMATCH: 'This request references an outdated Mission version.',
    CAPABILITY_REVOKED: 'Assistant payment permission was revoked.',
    HIDDEN_FEE_DETECTED: 'Undisclosed fee detected at checkout.',
    VELOCITY_EXCEEDED: 'Too many payment requests in the configured time window.',
    FIRST_TIME_MERCHANT_APPROVAL_REQUIRED: 'First payment to this merchant under this Mission requires your one-time approval.',
    PAYMENT_CANCELLED_BY_USER: 'This payment was cancelled by you during step-up review.',
    AWAITING_USER_APPROVAL: 'Paused awaiting your one-time approval before authorization can resume.',
    AP2_SIGNATURE_INVALID: 'Signed AP2 mandate signature verification failed.',
    MERCHANT_CHECKOUT_SIGNATURE_INVALID: 'Merchant checkout JWT signature verification failed.',
    CHECKOUT_HASH_MISMATCH: 'Checkout hash did not match the signed AP2 mandate.',
    TAZAMA_UNAVAILABLE: 'External risk screening was unavailable; payment failed closed.',
    TAZAMA_TIMEOUT: 'External risk screening timed out; payment failed closed.',
    TAZAMA_MALFORMED_RESULT: 'External risk response could not be validated; payment failed closed.',
    TAZAMA_CORRELATION_MISMATCH: 'External risk response did not match this payment; payment failed closed.',
    TAZAMA_REPLAYED_RESULT: 'Duplicate risk evaluation rejected.',
    RISK_CHECK_BLOCKED: 'Risk screening blocked this payment.',
    RISK_CHECK_ASK_USER: 'Risk screening requested your review before proceeding.',
    RISK_EVALUATION_FAILED: 'Risk evaluation could not be trusted; payment failed closed.',
    PROVIDER_TIMEOUT_UNKNOWN_STATE: 'Payment provider timed out; status is unknown and blind retry is blocked.',
    PROVIDER_DECLINED: 'Payment provider declined this transaction.',
    AUTHORIZED_WITHIN_POLICY: 'Request met all Mission and verification rules.',
  };
  return map[code] ?? code.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
}

/**
 * Strictly maps backend permit_state / attempt state into the 4-stage lifecycle.
 * NEVER marks a stage completed without explicit backend/provider state evidence.
 */
export function buildPermitLifecycle(input: {
  decision: string;
  backendState: string;
  permitState?: string;
  timestamps?: Partial<Record<PermitStageKey, string>>;
}): PermitStageItem[] {
  const s = (input.backendState || '').toUpperCase();
  const ps = (input.permitState || '').toUpperCase();
  const d = (input.decision || '').toUpperCase();
  const ts = input.timestamps ?? {};

  const isHardBlocked = d === 'BLOCK' || s === 'BLOCKED' || s === 'DENIED';
  const isIssued = !isHardBlocked && (ps !== '' || ['AUTHORIZED', 'ISSUED', 'SENT', 'PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'CAPTURED', 'SUCCEEDED', 'UNKNOWN'].includes(s));
  const isSent = ['SENT', 'SENT_TO_PROVIDER', 'PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'CAPTURED', 'SUCCEEDED', 'UNKNOWN'].includes(s)
    || ['SENT_TO_PROVIDER', 'PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'CAPTURED'].includes(ps);
  const isProviderAuth = ['PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'CAPTURED', 'SUCCEEDED'].includes(s)
    || ['PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'CAPTURED'].includes(ps);
  const isCaptured = ['CAPTURED', 'SUCCEEDED', 'SETTLED'].includes(s) || ps === 'CAPTURED';

  const stageStatus = (done: boolean, prevDone: boolean, blockedHere: boolean): PermitStageItem['status'] => {
    if (done) return 'completed';
    if (blockedHere) return 'blocked';
    if (prevDone && !isHardBlocked) return 'active';
    return 'upcoming';
  };

  return [
    {
      key: 'Issued',
      label: 'Issued',
      description: 'KYNEX evaluated the request and issued a single-use permit.',
      status: stageStatus(isIssued, true, isHardBlocked),
      timestamp: isIssued ? ts.Issued : undefined,
      note: isHardBlocked ? 'Blocked before permit issuance' : undefined,
    },
    {
      key: 'SentToProvider',
      label: 'SentToProvider',
      description: 'The authorized payment request was sent to the payment provider.',
      status: stageStatus(isSent, isIssued, false),
      timestamp: isSent ? ts.SentToProvider : undefined,
      note: !isSent ? (isHardBlocked ? 'Not sent' : 'Not yet dispatched') : s === 'UNKNOWN' ? 'Outcome unknown — reconcile before retrying' : undefined,
    },
    {
      key: 'AuthorizedAtProvider',
      label: 'AuthorizedAtProvider',
      description: 'The payment provider confirmed authorization for the amount.',
      status: stageStatus(isProviderAuth, isSent && s !== 'UNKNOWN', false),
      timestamp: isProviderAuth ? ts.AuthorizedAtProvider : undefined,
      note: !isProviderAuth ? (s === 'UNKNOWN' ? 'Awaiting provider status check' : 'Not yet confirmed by provider') : undefined,
    },
    {
      key: 'Captured',
      label: 'Captured',
      description: 'The authorized payment was captured and confirmed.',
      status: stageStatus(isCaptured, isProviderAuth, false),
      timestamp: isCaptured ? ts.Captured : undefined,
      note: !isCaptured ? (isProviderAuth ? 'Awaiting merchant capture' : 'Pending prior stages') : undefined,
    },
  ];
}

export function mapPaymentAttemptToActivity(att: PaymentAttemptView): ActivityRecord {
  const s = att.state.toUpperCase();
  const d = att.decision.toUpperCase();
  let outcome: ActivityOutcome = 'failed';
  if (d === 'BLOCK' || s === 'BLOCKED' || s === 'DENIED') {
    outcome = 'blocked';
  } else if (d === 'ASK_USER' && ['PENDING', 'AWAITING_APPROVAL', 'ASK_USER'].includes(s)) {
    outcome = 'awaiting';
  } else if (['SUCCEEDED', 'CAPTURED', 'SETTLED'].includes(s)) {
    outcome = 'completed';
  } else if (['CANCELLED', 'ABORTED', 'VOIDED', 'EXPIRED'].includes(s)) {
    outcome = 'cancelled';
  } else if (['AUTHORIZED', 'HELD', 'SENT', 'PROVIDER_AUTHORIZED', 'CAPTURE_SENT', 'UNKNOWN'].includes(s)) {
    outcome = 'awaiting';
  }

  const firstReason = att.reason_codes[0] ? reasonCodeToPlainLanguage(att.reason_codes[0]) : 'Recorded payment attempt.';
  const merchantTrusted = att.merchant_verification_status
    ? att.merchant_verification_status.toUpperCase() === 'VERIFIED'
    : d !== 'BLOCK';
  const ap2Status =
    att.ap2_verified === true ? 'VERIFIED' : att.ap2_verified === false ? 'FAILED' : 'NOT_PRESENT';

  const eventTimestamps: Partial<Record<PermitStageKey, string>> = {};
  for (const ev of att.lifecycle_events ?? []) {
    switch (ev.event_type) {
      case 'PERMIT_ISSUED':
        eventTimestamps.Issued = ev.occurred_at;
        break;
      case 'SENT_TO_PROVIDER':
        eventTimestamps.SentToProvider = ev.occurred_at;
        break;
      case 'AUTHORIZED_AT_PROVIDER':
        eventTimestamps.AuthorizedAtProvider = ev.occurred_at;
        break;
      case 'CAPTURED':
        eventTimestamps.Captured = ev.occurred_at;
        break;
      default:
        break;
    }
  }

  return {
    tx_id: att.tx_id,
    reference: att.tx_id,
    merchant_id: att.merchant_id,
    merchant_name: att.merchant_name || att.merchant_id,
    merchant_domain: att.merchant_domain || 'Unavailable in current payment response',
    merchant_trusted: merchantTrusted,
    payee_id: att.payee_id,
    agent_id: att.agent_id,
    agent_name: att.agent_name || att.agent_id,
    mission_id: att.mission_id,
    mission_name: att.mission_purpose || att.mission_id,
    mission_version: att.mission_version,
    currency: att.currency || 'INR',
    quoted_amount_paise: att.quoted_amount_paise,
    requested_amount_paise: att.amount_paise,
    checkout_hash: att.checkout_hash ?? '',
    decision: d === 'ALLOW' || d === 'ASK_USER' ? d : 'BLOCK',
    outcome,
    backend_state: att.state,
    permit_id: att.permit_id,
    permit_state: att.permit_state,
    provider_ref: att.provider_ref,
    capture_ref: att.capture_ref,
    provider_code: att.provider_code,
    settlement_status: att.settlement_status,
    capability_grant_id: att.capability_grant_id,
    allow_step_up_approval: d === 'ASK_USER' && outcome === 'awaiting' && Boolean(att.checkout_hash),
    provider_confirmed_no_debit: d === 'BLOCK' || s === 'ABORTED',
    summary: firstReason,
    reason_codes: att.reason_codes ?? [],
    ap2_status: ap2Status,
    ap2_flow_mode: att.ap2_flow_mode,
    ap2_verification_status: att.ap2_verification_status,
    ap2_verification_errors: att.ap2_verification_errors,
    ap2_transaction_id: att.ap2_transaction_id,
    ap2_closed_leaf_hash: att.ap2_closed_leaf_hash,
    ap2_context_id: att.ap2_context_id,
    ap2_task_id: att.ap2_task_id,
    payment_credential_ref: att.payment_credential_ref,
    ap2_receipt_ref: att.ap2_receipt_ref,
    ap2_receipt_status: att.ap2_receipt_status,
    ap2_receipt_format: att.ap2_receipt_format,
    ap2_receipt_sha256: att.ap2_receipt_sha256,
    ap2_artifacts: att.ap2_artifacts,
    lifecycle_events: att.lifecycle_events,
    timestamp_iso: att.created_at,
    permit_timestamps: {
      Issued: eventTimestamps.Issued ?? (att.permit_id ? att.created_at : undefined),
      SentToProvider: eventTimestamps.SentToProvider,
      AuthorizedAtProvider: eventTimestamps.AuthorizedAtProvider,
      Captured: eventTimestamps.Captured ?? (['SUCCEEDED', 'CAPTURED', 'SETTLED'].includes(s) ? att.updated_at : undefined),
    },
    is_fixture: false,
  };
}

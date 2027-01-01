import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AppProvider } from '../context/AppContext';
import { AppRoutes } from '../App';
import { setSessionToken } from '../services/apiClient';
import type { PaymentAttemptView } from '../types/api';

function makeAttempt(overrides: Partial<PaymentAttemptView> = {}): PaymentAttemptView {
  return {
    attempt_id: 'att-ap2-1',
    tx_id: 'AP2_HP_DEMO_001',
    agent_id: 'AGT_AP2_SHOPPING',
    agent_name: 'Google AP2 Shopping Agent (HP)',
    mission_id: 'MIS_AP2_HP',
    mission_purpose: 'AP2 Shopping Mission',
    mission_owner_user_id: 'user-1',
    mission_version: 1,
    merchant_id: 'merchant_1',
    merchant_name: 'Generic Merchant',
    merchant_domain: 'demo-merchant.example',
    merchant_verification_status: 'VERIFIED',
    payee_id: 'merchant_1',
    checkout_hash: 'chk_demo_hash_123',
    quoted_amount_paise: 10000,
    amount_paise: 12000,
    quantity: 1,
    currency: 'USD',
    decision: 'ASK_USER',
    state: 'ASK_USER',
    reason_codes: ['PRICE_DRIFT_EXCEEDED'],
    ap2_verified: true,
    ap2_flow_mode: 'DIRECT',
    ap2_verification_status: 'VERIFIED',
    ap2_transaction_id: 'chk_demo_hash_123',
    ap2_context_id: 'ctx-demo-1',
    ap2_task_id: 'task-demo-1',
    payment_credential_ref: 'ap2_card_ref_0123456789abcdef',
    capability_grant_id: 'GRT_DEMO_1',
    settlement_status: 'NOT_SETTLED',
    ap2_artifacts: [
      {
        role: 'CLOSED_CHECKOUT_MANDATE',
        media_type: 'application/dc+sd-jwt',
        serialization: 'COMPACT_SD_JWT',
        sha256_hex: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        sha256_b64url: 'q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k',
        verification_result: 'VERIFIED',
      },
    ],
    lifecycle_events: [
      {
        sequence_number: 1,
        event_type: 'PAYMENT_REQUEST_RECEIVED',
        occurred_at: '2026-12-30T07:00:00Z',
        event_source: 'GO_GATEWAY',
        details: { protocol: 'AP2', attempt_state: 'RECEIVED' },
      },
      {
        sequence_number: 2,
        event_type: 'AP2_VERIFICATION_PASSED',
        occurred_at: '2026-12-30T07:00:01Z',
        event_source: 'RUST_CORE',
        details: { ap2_verified: true },
      },
    ],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  };
}

function createSSEMockStream() {
  const encoder = new TextEncoder();
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
  });
  return {
    stream,
    send(event: string, data: unknown) {
      controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
    },
    close() {
      controller.close();
    },
  };
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppProvider initialMode="live">
        <AppRoutes />
      </AppProvider>
    </MemoryRouter>,
  );
}

describe('Live AP2 Activity SSE & Transaction Detail', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setSessionToken(null);
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('streams real-time ASK_USER -> SUCCEEDED updates without manual refresh or duplicate rows', async () => {
    setSessionToken('pg_sess_live_sse');
    expect(window.sessionStorage.getItem('kynex_session_token')).toBeNull();
    const sse = createSSEMockStream();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/session')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-sse-1',
            user_id: 'user-1',
            username: 'judge@kynex.dev',
            display_name: 'Judge Demo',
            auth_method: 'WEBAUTHN_PASSKEY',
            created_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 600_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/payments/stream')) {
        return new Response(sse.stream, {
          status: 200,
          headers: { 'Content-Type': 'text/event-stream' },
        });
      }
      if (url.startsWith('/v1/payments')) {
        return new Response(JSON.stringify({ payments: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ missions: [], merchants: [], agents: [], gateway_status: 'ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderAt('/activity');

    sse.send('connected', { status: 'connected' });
    expect(await screen.findByLabelText(/Live activity status: Live/i)).toBeInTheDocument();

    // New AP2 transaction arrives as ASK_USER over SSE.
    sse.send('payment_updated', makeAttempt());
    expect(await screen.findByText('AP2_HP_DEMO_001')).toBeInTheDocument();
    const listSection = screen.getByRole('region', { name: /Payment attempts/i });
    expect(within(listSection).getByText('Pending decision')).toBeInTheDocument();
    expect(within(listSection).getByText('AP2 HP')).toBeInTheDocument();
    expect(within(listSection).getByText('AP2 Verified')).toBeInTheDocument();

    // Same tx_id updates in-place to SUCCEEDED (no duplicate row).
    sse.send(
      'payment_updated',
      makeAttempt({
        decision: 'ALLOW',
        state: 'SUCCEEDED',
        permit_id: 'PMT_DEMO_1',
        permit_state: 'CAPTURED',
        settlement_status: 'CAPTURED',
        provider_ref: 'mock_auth_1',
        capture_ref: 'mock_cap_1',
      }),
    );
    await waitFor(() => {
      expect(within(listSection).getByText('Completed')).toBeInTheDocument();
    });
    expect(within(listSection).getAllByText('AP2_HP_DEMO_001')).toHaveLength(1);

    // Second distinct newer transaction appears independently and first in chronological order.
    sse.send(
      'payment_updated',
      makeAttempt({
        attempt_id: 'att-ap2-2',
        tx_id: 'AP2_HP_BLOCKED_002',
        decision: 'BLOCK',
        state: 'BLOCKED',
        ap2_verified: false,
        reason_codes: ['UNIT_PRICE_EXCEEDED'],
        created_at: new Date(Date.now() + 5000).toISOString(),
      }),
    );
    expect(await within(listSection).findByText('AP2_HP_BLOCKED_002')).toBeInTheDocument();
    expect(within(listSection).getByText('Blocked')).toBeInTheDocument();
    const links = within(listSection).getAllByRole('link');
    expect(links[0]).toHaveAttribute('href', '/security-block/AP2_HP_BLOCKED_002');
    expect(links[1]).toHaveAttribute('href', '/activity/AP2_HP_DEMO_001');

    sse.close();
  });

  it('falls back to polling when SSE endpoint is unsupported and renders AP2 lifecycle events in detail page', async () => {
    setSessionToken('pg_sess_poll_fallback');
    expect(window.sessionStorage.getItem('kynex_session_token')).toBeNull();
    let listCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/session')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-poll-1',
            user_id: 'user-1',
            username: 'judge@kynex.dev',
            display_name: 'Judge Demo',
            auth_method: 'WEBAUTHN_PASSKEY',
            created_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 600_000).toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/payments/stream')) {
        return new Response(JSON.stringify({ error_code: 'STREAM_UNSUPPORTED' }), {
          status: 501,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/v1/payments/AP2_HP_DEMO_001')) {
        return new Response(
          JSON.stringify(
            makeAttempt({
              decision: 'ALLOW',
              state: 'SUCCEEDED',
              permit_id: 'PMT_DETAIL_1',
              permit_state: 'CAPTURED',
              settlement_status: 'CAPTURED',
            }),
          ),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('/v1/payments')) {
        listCalls += 1;
        return new Response(
          JSON.stringify({
            payments: listCalls >= 1 ? [makeAttempt({ decision: 'ALLOW', state: 'SUCCEEDED', permit_id: 'PMT_DETAIL_1', permit_state: 'CAPTURED', settlement_status: 'CAPTURED' })] : [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ missions: [], merchants: [], agents: [], gateway_status: 'ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderAt('/activity/AP2_HP_DEMO_001');
    expect(await screen.findByText(/Recorded lifecycle events/i)).toBeInTheDocument();
    expect(screen.getByText('PAYMENT_REQUEST_RECEIVED')).toBeInTheDocument();
    expect(screen.getByText('AP2_VERIFICATION_PASSED')).toBeInTheDocument();
    expect(screen.getByText(/CAPTURED/)).toBeInTheDocument();
  });
});

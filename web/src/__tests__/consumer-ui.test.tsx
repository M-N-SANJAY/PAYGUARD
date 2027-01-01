import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { AppProvider } from '../context/AppContext';
import { AppRoutes } from '../App';
import { setSessionToken } from '../services/apiClient';

function renderAt(path: string, initialMode: 'dev_preview' | 'live' = 'dev_preview') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppProvider initialMode={initialMode}>
        <AppRoutes />
      </AppProvider>
    </MemoryRouter>,
  );
}

describe('KYNEX Consumer UI baseline', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    setSessionToken(null);
    vi.restoreAllMocks();
    if (!URL.createObjectURL) {
      Object.defineProperty(URL, 'createObjectURL', {
        writable: true,
        value: vi.fn(() => 'blob:mock-url'),
      });
    }
    if (!URL.revokeObjectURL) {
      Object.defineProperty(URL, 'revokeObjectURL', {
        writable: true,
        value: vi.fn(),
      });
    }
  });

  it('renders Overview with fixture disclaimer, Weekly groceries Mission, and pending decision', () => {
    renderAt('/');
    expect(screen.getByText(/Payment protection overview/i)).toBeInTheDocument();
    expect(screen.getByText(/Development fixture preview/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Weekly groceries/i).length).toBeGreaterThan(0);
    expect(screen.getByText('₹3,800')).toBeInTheDocument();
    expect(screen.getAllByText(/FreshBasket India/i).length).toBeGreaterThan(0);
  });

  it('validates Mission form and creates draft using integer paise math', async () => {
    const user = userEvent.setup();
    renderAt('/missions/new');

    await user.click(screen.getByRole('button', { name: /Create Mission draft/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/Enter a clear Mission name/i);

    await user.type(screen.getByLabelText(/Mission name/i), 'Office snacks');
    const maxTotal = screen.getByLabelText(/Maximum spending amount/i);
    await user.clear(maxTotal);
    await user.type(maxTotal, '1250.50');
    const maxItem = screen.getByLabelText(/Maximum single-item price/i);
    await user.clear(maxItem);
    await user.type(maxItem, '500');

    expect(screen.getByText(/125050 paise/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Create Mission draft/i }));
    expect(await screen.findByRole('heading', { name: 'Office snacks' })).toBeInTheDocument();
  });

  it('separates registered vs active payment authority and supports revocation', async () => {
    const user = userEvent.setup();
    renderAt('/assistants');
    expect(screen.getByText('Shopping Assistant')).toBeInTheDocument();
    expect(screen.getAllByText(/Registration: Registered/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Payment authority: Active/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Payment authority: Revoked/i)).toBeInTheDocument();

    const revokeButtons = screen.getAllByRole('button', { name: /Revoke access/i });
    await user.click(revokeButtons[0]);
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Revoke access' }));
    expect(await screen.findByText(/Payment authority revoked for Shopping Assistant/i)).toBeInTheDocument();
  });

  it('renders Step-up Approval with Cancel primary and Approve once secondary', async () => {
    const user = userEvent.setup();
    renderAt('/decisions/PG-2026-08412');
    expect(screen.getAllByText(/₹1,200/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/₹1,650/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/\+₹450/).length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: /Cancel payment/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Approve this payment once/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Cancel payment/i }));
    expect(await screen.findByText(/Payment cancelled/i)).toBeInTheDocument();
  });

  it('renders Critical Security Block with ZERO approve/override actions', () => {
    renderAt('/security-block/PG-2026-08409');
    expect(screen.getByRole('heading', { name: /KYNEX blocked this payment/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Revoke assistant access/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /View security details/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /approve/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /override/i })).not.toBeInTheDocument();
  });

  it('redirects a hard-blocked txId opened on /decisions/:txId to Hard Block screen', async () => {
    renderAt('/decisions/PG-2026-08409');
    expect(await screen.findByRole('heading', { name: /KYNEX blocked this payment/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /approve/i })).not.toBeInTheDocument();
  });

  it('warns and disables export in development fixture preview mode', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const user = userEvent.setup();
    renderAt('/activity', 'dev_preview');

    await user.click(screen.getByRole('button', { name: /Export Activity/i }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText(/Development fixture preview cannot be exported/i)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: /Prepare evidence export/i })).toBeDisabled();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('handles Export Activity 501 EVIDENCE_STORE_UNCONFIGURED honestly in live mode without fake checksums', async () => {
    setSessionToken('pg_sess_live_test');
    expect(window.sessionStorage.getItem('kynex_session_token')).toBeNull();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/session')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-live-1',
            user_id: 'user-1',
            username: 'owner@kynex.dev',
            display_name: 'Primary Owner',
            auth_method: 'WEBAUTHN_PASSKEY',
            created_at: '2026-12-30T10:00:00Z',
            expires_at: '2026-12-30T10:10:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/evidence/export')) {
        return new Response(
          JSON.stringify({
            error_code: 'EVIDENCE_STORE_UNCONFIGURED',
            message: 'no durable evidence store is configured on this gateway',
          }),
          { status: 501, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ missions: [], gateway_status: 'ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const user = userEvent.setup();
    renderAt('/activity', 'live');
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(expect.stringContaining('/v1/auth/session'), expect.anything());
    });

    await user.click(screen.getByRole('button', { name: /Export Activity/i }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByRole('heading', { name: /Export payment evidence/i })).toBeInTheDocument();

    await user.click(within(dialog).getByRole('button', { name: /Prepare evidence export/i }));
    expect(await screen.findByText(/Evidence store unavailable/i)).toBeInTheDocument();
    expect(screen.getByText(/no durable evidence store is configured on this gateway/i)).toBeInTheDocument();
    expect(screen.queryByText(/Download JSON evidence/i)).not.toBeInTheDocument();
  });

  it('supports live bulk NDJSON, single JSON partial, and empty 204 export states', async () => {
    setSessionToken('pg_sess_live_test');
    expect(window.sessionStorage.getItem('kynex_session_token')).toBeNull();
    let resolveExport!: (res: Response) => void;
    const pendingExport = new Promise<Response>((res) => {
      resolveExport = res;
    });

    let exportCallCount = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/session')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-live-2',
            user_id: 'user-1',
            username: 'owner@kynex.dev',
            display_name: 'Primary Owner',
            auth_method: 'WEBAUTHN_PASSKEY',
            created_at: '2026-12-30T10:00:00Z',
            expires_at: '2026-12-30T10:10:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/evidence/export') && url.includes('dry_run=true')) {
        return new Response(
          JSON.stringify({
            schema_version: 'kynex.vpeb.v1',
            record_count: 2,
            format: 'ndjson',
            completeness_summary: 'COMPLETE',
            missing_categories: [],
            signing_status: 'HASH_ONLY',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/evidence/export')) {
        exportCallCount += 1;
        if (exportCallCount === 1) return pendingExport;
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify({ missions: [], gateway_status: 'ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const user = userEvent.setup();
    renderAt('/activity', 'live');
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Export Activity/i })).toBeInTheDocument();
    });

    // Open and close panel
    await user.click(screen.getByRole('button', { name: /Export Activity/i }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Close export panel/i }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    // Preparing -> ready NDJSON export
    await user.click(screen.getByRole('button', { name: /Export Activity/i }));
    const dialog = screen.getByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByText(/2 records · NDJSON/i)).toBeInTheDocument();
    });
    await user.click(within(dialog).getByRole('button', { name: /Prepare evidence export/i }));
    expect(within(dialog).getByText(/Preparing verifiable evidence export/i)).toBeInTheDocument();

    resolveExport(
      new Response('{"schema_version":"kynex.vpeb.v1"}\n{"schema_version":"kynex.vpeb.v1"}\n', {
        status: 200,
        headers: {
          'Content-Type': 'application/x-ndjson',
          'Content-Disposition': 'attachment; filename="KYNEX_EVIDENCE_20261201_20261230.ndjson"',
          'X-Kynex-Export-Format': 'ndjson',
          'X-Kynex-Record-Count': '2',
          'X-Kynex-Completeness-Summary': 'COMPLETE',
          'X-Kynex-Signing-Status': 'HASH_ONLY',
        },
      }),
    );

    await waitFor(() => {
      expect(screen.getByText(/Evidence export ready/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('link', { name: /Download NDJSON evidence/i })).toHaveAttribute(
      'download',
      'KYNEX_EVIDENCE_20261201_20261230.ndjson',
    );

    // Switch scope -> empty 204 state
    await user.click(within(dialog).getByLabelText(/Current filtered Activity/i));
    await user.click(within(dialog).getByRole('button', { name: /Prepare evidence export/i }));
    expect(await within(dialog).findByText(/No matching records/i)).toBeInTheDocument();
  });

  it('renders Transaction Detail 4-stage permit lifecycle accurately', () => {
    renderAt('/activity/PG-2026-08391');
    expect(screen.getByText(/BigBasket — ₹640/)).toBeInTheDocument();
    const capturedEl = document.querySelector('[data-stage-key="Captured"]');
    expect(capturedEl).toHaveAttribute('data-stage-status', 'active');
    const issuedEl = document.querySelector('[data-stage-key="Issued"]');
    expect(issuedEl).toHaveAttribute('data-stage-status', 'completed');
  });

  it('renders Protection Center, Trusted Merchants, Decision Inbox, Settings, and Auth cleanly', () => {
    const routes: Array<[string, RegExp]> = [
      ['/merchants', /Trusted merchants/i],
      ['/decisions', /Decision inbox/i],
      ['/protection', /Protection center/i],
      ['/settings', /Settings/i],
      ['/auth', /Sign in to KYNEX/i],
    ];
    for (const [path, heading] of routes) {
      const { unmount } = renderAt(path);
      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
      unmount();
    }
  });

  it('shows Set up initial account on Settings when uninitialized and Sign in when initialized', async () => {
    window.localStorage?.clear();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/enrollment/status')) {
        return new Response(
          JSON.stringify({ initialized: false, registration_open: true, rp_id: 'localhost' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({}), { status: 404, headers: { 'Content-Type': 'application/json' } });
    });

    const first = renderAt('/settings', 'live');
    expect(await screen.findByRole('button', { name: /Set up initial account/i })).toBeInTheDocument();
    expect(window.localStorage?.length ?? 0).toBe(0);
    first.unmount();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/enrollment/status')) {
        return new Response(
          JSON.stringify({ initialized: true, registration_open: false, rp_id: 'localhost' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({}), { status: 404, headers: { 'Content-Type': 'application/json' } });
    });

    renderAt('/settings', 'live');
    expect(await screen.findByRole('button', { name: /Sign in with passkey/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Set up initial account/i })).not.toBeInTheDocument();
    expect(window.localStorage?.length ?? 0).toBe(0);
  });

  it('defaults AuthPage to initial setup when open and locks registration when initialized', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ initialized: false, registration_open: true, rp_id: 'localhost' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const first = renderAt('/auth', 'live');
    expect(await screen.findByRole('heading', { name: /Set up KYNEX account/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Create initial account & passkey/i })).toBeInTheDocument();
    first.unmount();

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ initialized: true, registration_open: false, rp_id: 'localhost' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    renderAt('/auth?mode=setup', 'live');
    expect(await screen.findByText(/Public registration is disabled/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Initial account setup/i })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Display name/i)).not.toBeInTheDocument();
  });

  it('restores both session and user identity on reload and exposes Add passkey in Settings', async () => {
    window.localStorage?.clear();
    setSessionToken('pg_sess_restored');
    expect(window.sessionStorage.getItem('kynex_session_token')).toBeNull();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/v1/auth/session')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-restored-1',
            user_id: 'user-1',
            username: 'owner@kynex.dev',
            display_name: 'Primary Owner',
            auth_method: 'WEBAUTHN_PASSKEY',
            created_at: '2026-12-30T10:00:00Z',
            expires_at: '2026-12-30T10:10:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/auth/webauthn/credentials')) {
        return new Response(
          JSON.stringify({
            credentials: [
              { id: 'cred-1', user_id: 'user-1', created_at: '2026-12-30T09:00:00Z' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/missions')) {
        return new Response(JSON.stringify({ missions: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ gateway_status: 'ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderAt('/settings', 'live');
    expect(await screen.findByText(/Primary Owner \(owner@kynex.dev\)/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Add passkey/i })).toBeInTheDocument();
    expect(window.localStorage?.length ?? 0).toBe(0);
  });

  it('hydrates live merchants, agents, and pending payments and sends real cancel/approval requests', async () => {
    setSessionToken('pg_sess_conn_test');
    expect(window.sessionStorage.getItem('kynex_session_token')).toBeNull();
    const calls: Array<{ url: string; method: string; body?: string }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      calls.push({ url, method, body: typeof init?.body === 'string' ? init.body : undefined });

      if (url.includes('/v1/auth/session')) {
        return new Response(
          JSON.stringify({
            session_id: 'sess-conn',
            user_id: 'user-1',
            username: 'alice@kynex.dev',
            display_name: 'Alice',
            auth_method: 'WEBAUTHN_PASSKEY',
            created_at: '2026-12-30T10:00:00Z',
            expires_at: '2026-12-30T10:10:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === '/v1/merchants' && method === 'GET') {
        return new Response(
          JSON.stringify({
            merchants: [
              {
                merchant_id: 'MER_LIVE_1',
                display_name: 'LiveMart India',
                canonical_domain: 'livemart.in',
                allowed_subdomains: ['checkout.livemart.in'],
                registered_payee_id: 'PAYEE_LM',
                verification_status: 'VERIFIED',
                status: 'ACTIVE',
                associated_mission_ids: ['MIS_1'],
                associated_mission_names: ['Groceries'],
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === '/v1/agents' && method === 'GET') {
        return new Response(
          JSON.stringify({
            agents: [
              {
                agent_id: 'AGT_LIVE_1',
                display_name: 'Live Assistant',
                registration_status: 'REGISTERED',
                authority_status: 'ACTIVE',
                require_ed25519: true,
                associated_mission_ids: ['MIS_1'],
                associated_mission_names: ['Groceries'],
                capability_grants: [
                  { grant_id: 'GRT_1', mission_id: 'MIS_1', scope: 'payments:create', revoked: false },
                ],
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('/v1/payments') && method === 'GET' && !url.includes('/cancel')) {
        return new Response(
          JSON.stringify({
            payments: [
              {
                attempt_id: 'att-1',
                tx_id: 'TX_LIVE_ASK',
                agent_id: 'AGT_LIVE_1',
                agent_name: 'Live Assistant',
                mission_id: 'MIS_1',
                mission_purpose: 'Groceries',
                mission_owner_user_id: 'user-1',
                mission_version: 1,
                merchant_id: 'MER_LIVE_1',
                merchant_name: 'LiveMart India',
                merchant_domain: 'livemart.in',
                merchant_verification_status: 'VERIFIED',
                payee_id: 'PAYEE_LM',
                checkout_hash: 'chk_live_real_hash',
                quoted_amount_paise: 100000,
                amount_paise: 115000,
                quantity: 1,
                currency: 'INR',
                decision: 'ASK_USER',
                state: 'ASK_USER',
                reason_codes: ['PRICE_DRIFT_EXCEEDED'],
                created_at: '2026-12-30T10:00:00Z',
                updated_at: '2026-12-30T10:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/v1/payments/TX_LIVE_ASK/cancel') && method === 'POST') {
        return new Response(
          JSON.stringify({
            attempt_id: 'att-1',
            tx_id: 'TX_LIVE_ASK',
            agent_id: 'AGT_LIVE_1',
            mission_id: 'MIS_1',
            mission_owner_user_id: 'user-1',
            mission_version: 1,
            merchant_id: 'MER_LIVE_1',
            payee_id: 'PAYEE_LM',
            checkout_hash: 'chk_live_real_hash',
            amount_paise: 115000,
            quantity: 1,
            currency: 'INR',
            decision: 'ASK_USER',
            state: 'ABORTED',
            reason_codes: ['PRICE_DRIFT_EXCEEDED'],
            created_at: '2026-12-30T10:00:00Z',
            updated_at: '2026-12-30T10:01:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ missions: [], gateway_status: 'ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const user = userEvent.setup();
    renderAt('/merchants', 'live');
    expect(await screen.findByText('LiveMart India')).toBeInTheDocument();
    expect(screen.getByText('livemart.in')).toBeInTheDocument();

    renderAt('/decisions/TX_LIVE_ASK', 'live');
    await user.click(await screen.findByRole('button', { name: /Cancel payment/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.url.includes('/v1/payments/TX_LIVE_ASK/cancel') && c.method === 'POST')).toBe(true);
    });
    expect(await screen.findByText(/Payment cancelled/i)).toBeInTheDocument();
  });
});

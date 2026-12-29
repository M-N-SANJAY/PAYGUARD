import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { AppProvider } from '../context/AppContext';
import { AppRoutes } from '../App';

function renderAt(path: string, initialMode: 'dev_preview' | 'live' = 'dev_preview') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppProvider initialMode={initialMode}>
        <AppRoutes />
      </AppProvider>
    </MemoryRouter>,
  );
}

describe('PAYGUARD Consumer UI baseline', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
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
    expect(screen.getByRole('heading', { name: /PAYGUARD blocked this payment/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Revoke assistant access/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /View security details/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /approve/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /override/i })).not.toBeInTheDocument();
  });

  it('redirects a hard-blocked txId opened on /decisions/:txId to Hard Block screen', async () => {
    renderAt('/decisions/PG-2026-08409');
    expect(await screen.findByRole('heading', { name: /PAYGUARD blocked this payment/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /approve/i })).not.toBeInTheDocument();
  });

  it('filters Activity and handles Export Evidence 501 honestly without fake checksums', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('not implemented', { status: 501 }),
    );
    const user = userEvent.setup();
    renderAt('/activity');

    await user.selectOptions(screen.getByLabelText(/Filter by payment outcome/i), 'blocked');
    const listSection = screen.getByRole('region', { name: /Payment attempts/i });
    expect(within(listSection).getByText('QuickMart Express')).toBeInTheDocument();
    expect(within(listSection).queryByText('GreenLeaf Organics')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Export evidence/i }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText(/evidence-report\.pdf/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Prepare evidence package/i }));

    expect(await screen.findByText(/Backend export endpoint not available/i)).toBeInTheDocument();
    expect(screen.queryByText(/Download ZIP package/i)).not.toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledWith('/v1/evidence/export', expect.objectContaining({ method: 'POST' }));
  });

  it('supports successful server ZIP response in Export Evidence modal', async () => {
    const zipBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x00]);
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(zipBytes, {
        status: 200,
        headers: {
          'Content-Type': 'application/zip',
          'Content-Disposition': 'attachment; filename="payguard-evidence-test.zip"',
          'X-Payguard-Record-Count': '4',
        },
      }),
    );
    const user = userEvent.setup();
    renderAt('/activity');

    await user.click(screen.getByRole('button', { name: /Export evidence/i }));
    await user.click(screen.getByRole('button', { name: /Prepare evidence package/i }));

    await waitFor(() => {
      expect(screen.getByText(/Evidence package ready/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('link', { name: /Download ZIP package/i })).toHaveAttribute(
      'download',
      'payguard-evidence-test.zip',
    );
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
      ['/auth', /Sign in to PAYGUARD/i],
    ];
    for (const [path, heading] of routes) {
      const { unmount } = renderAt(path);
      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
      unmount();
    }
  });
});

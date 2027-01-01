import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Search, Download, ChevronRight } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { paymentService } from '../services/paymentService';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { EmptyState, ErrorBanner } from '../components/ui/Feedback';
import { ExportEvidenceModal } from '../components/activity/ExportEvidenceModal';
import { formatMinorAmount } from '../utils/money';
import { formatIsoDateIST, formatShortTimeIST, mapPaymentAttemptToActivity, daysAgoIsoDateIST, todayIsoDateIST } from '../utils/format';
import { cn } from '../utils/cn';

const LIVE_SYNC_META = {
  connected: { label: 'Live', dotClass: 'bg-restrained-teal', textClass: 'text-on-surface-variant' },
  reconnecting: { label: 'Reconnecting', dotClass: 'bg-warning animate-pulse', textClass: 'text-on-warning-container' },
  disconnected: { label: 'Disconnected', dotClass: 'bg-outline', textClass: 'text-on-surface-variant' },
} as const;

export const ActivityPage: React.FC = () => {
  const { activity, mode, liveSyncStatus, isAuthenticated, addLookedUpActivity } = useApp();
  const navigate = useNavigate();

  const [search, setSearch] = useState('');
  const [fromDate, setFromDate] = useState(() => daysAgoIsoDateIST(30));
  const [toDate, setToDate] = useState(() => todayIsoDateIST());
  const [merchantFilter, setMerchantFilter] = useState('all');
  const [assistantFilter, setAssistantFilter] = useState('all');
  const [outcomeFilter, setOutcomeFilter] = useState('all');
  const [exportOpen, setExportOpen] = useState(false);

  const [lookupTxId, setLookupTxId] = useState('');
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);

  const merchantOptions = useMemo(
    () => Array.from(new Set(activity.map((r) => r.merchant_name))).sort(),
    [activity],
  );
  const assistantOptions = useMemo(
    () => Array.from(new Set(activity.map((r) => r.agent_name))).sort(),
    [activity],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return activity.filter((r) => {
      if (q && !r.merchant_name.toLowerCase().includes(q) && !r.reference.toLowerCase().includes(q) && !r.merchant_domain.toLowerCase().includes(q)) {
        return false;
      }
      if (merchantFilter !== 'all' && r.merchant_name !== merchantFilter) return false;
      if (assistantFilter !== 'all' && r.agent_name !== assistantFilter) return false;
      if (outcomeFilter !== 'all' && r.outcome !== outcomeFilter) return false;
      const d = formatIsoDateIST(r.timestamp_iso);
      const effectiveTo = toDate && toDate < todayIsoDateIST() ? toDate : (toDate ? todayIsoDateIST() : '');
      if (fromDate && d < fromDate) return false;
      if (effectiveTo && d > effectiveTo) return false;
      return true;
    });
  }, [activity, search, merchantFilter, assistantFilter, outcomeFilter, fromDate, toDate]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = lookupTxId.trim();
    if (!id) return;
    setLookupBusy(true);
    setLookupError(null);
    try {
      const att = await paymentService.getPaymentAttempt(id);
      const rec = mapPaymentAttemptToActivity(att);
      addLookedUpActivity(rec);
      navigate(rec.decision === 'BLOCK' ? `/security-block/${rec.tx_id}` : `/activity/${rec.tx_id}`);
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : 'Transaction not found.');
    } finally {
      setLookupBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-space-6">
      <PageHeader
        title="Activity"
        description="Recorded AI-initiated payment attempts across your Missions and assistants."
        actions={
          <div className="flex items-center gap-space-3">
            {mode === 'live' && (
              <span
                role="status"
                aria-label={`Live activity status: ${LIVE_SYNC_META[liveSyncStatus].label}`}
                className={cn(
                  'inline-flex items-center gap-1.5 px-space-2.5 py-space-1 rounded-sm border border-outline-variant bg-surface-container font-mono text-mono-sm',
                  LIVE_SYNC_META[liveSyncStatus].textClass,
                )}
              >
                <span className={cn('w-2 h-2 rounded-full', LIVE_SYNC_META[liveSyncStatus].dotClass)} aria-hidden="true" />
                <span>{LIVE_SYNC_META[liveSyncStatus].label}</span>
              </span>
            )}
            <Button variant="secondary" onClick={() => setExportOpen(true)}>
              <Download className="w-4 h-4 text-primary" aria-hidden="true" />
              <span>Export Activity</span>
            </Button>
          </div>
        }
      />

      {mode === 'live' && (
        <div className="bg-surface-container border border-outline-variant rounded-lg p-space-4 flex flex-col sm:flex-row sm:items-end justify-between gap-space-4">
          <div className="min-w-0">
            <p className="font-label text-label-md text-on-surface">Look up a payment by Transaction ID</p>
            <p className="font-body text-body-sm text-on-surface-variant">
              Live payment attempts load automatically from your account; use this field to jump directly to a specific transaction ID.
            </p>
          </div>
          <form onSubmit={handleLookup} className="flex items-center gap-space-2 shrink-0">
            <input
              type="text"
              value={lookupTxId}
              onChange={(e) => setLookupTxId(e.target.value)}
              placeholder="TX_ID..."
              aria-label="Transaction ID lookup"
              className="px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary w-48"
            />
            <Button type="submit" variant="primary" size="sm" disabled={lookupBusy}>
              {lookupBusy ? 'Checking...' : 'Look up'}
            </Button>
          </form>
        </div>
      )}

      {lookupError && <ErrorBanner message={lookupError} />}

      {/* Search & Filter Controls */}
      <section aria-label="Search and filter activity" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1.4fr_1fr_1fr_1fr_1fr_1fr] gap-space-3">
        <div className="relative">
          <Search className="w-4 h-4 text-on-surface-variant absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search merchant or reference"
            aria-label="Search merchant or transaction reference"
            className="w-full pl-9 pr-space-3 py-space-2 rounded border border-outline bg-surface-container text-body-sm text-on-surface focus:border-primary focus:ring-primary"
          />
        </div>

        <input
          type="date"
          value={fromDate}
          onChange={(e) => setFromDate(e.target.value)}
          aria-label="Filter from date"
          className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
        />
        <input
          type="date"
          value={toDate}
          onChange={(e) => setToDate(e.target.value)}
          aria-label="Filter to date"
          className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
        />

        <select
          value={assistantFilter}
          onChange={(e) => setAssistantFilter(e.target.value)}
          aria-label="Filter by AI assistant"
          className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-body-sm text-on-surface focus:border-primary focus:ring-primary"
        >
          <option value="all">All assistants</option>
          {assistantOptions.map((a) => (
            <option key={a} value={a}>{a}</option>
          ))}
        </select>

        <select
          value={merchantFilter}
          onChange={(e) => setMerchantFilter(e.target.value)}
          aria-label="Filter by merchant"
          className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-body-sm text-on-surface focus:border-primary focus:ring-primary"
        >
          <option value="all">All merchants</option>
          {merchantOptions.map((m) => (
            <option key={m} value={m}>{m}</option>
          ))}
        </select>

        <select
          value={outcomeFilter}
          onChange={(e) => setOutcomeFilter(e.target.value)}
          aria-label="Filter by payment outcome"
          className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-body-sm text-on-surface focus:border-primary focus:ring-primary"
        >
          <option value="all">All outcomes</option>
          <option value="completed">Completed</option>
          <option value="awaiting">Pending</option>
          <option value="cancelled">Cancelled</option>
          <option value="blocked">Blocked</option>
          <option value="failed">Failed</option>
        </select>
      </section>

      {/* Rows */}
      {filtered.length === 0 ? (
        <EmptyState
          title="No matching activity"
          description="No payment attempts match your current date range and filters."
        />
      ) : (
        <section aria-label="Payment attempts" className="bg-surface-container border border-outline-variant rounded-lg overflow-hidden">
          <div className="hidden lg:grid lg:grid-cols-[2fr_1.2fr_1.1fr_0.9fr_1.1fr_1.25fr_24px] gap-space-4 px-space-6 py-space-3 border-b border-outline-variant bg-surface-container-low items-center">
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Merchant</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">AI assistant</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Mission</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Amount</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Date &amp; time</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Outcome</span>
            <span className="sr-only">Open</span>
          </div>

          <div className="divide-y divide-outline-variant">
            {filtered.map((r) => {
              const target =
                r.outcome === 'blocked'
                  ? `/security-block/${r.tx_id}`
                  : r.outcome === 'awaiting' && r.decision === 'ASK_USER'
                    ? `/decisions/${r.tx_id}`
                    : `/activity/${r.tx_id}`;
              const isWarning = r.outcome === 'awaiting' && r.decision === 'ASK_USER';
              const isCritical = r.outcome === 'blocked' || r.backend_state === 'UNKNOWN';

              return (
                <Link
                  key={r.tx_id}
                  to={target}
                  className={cn(
                    'group block px-space-6 py-space-4 transition-colors duration-state-change',
                    isWarning && 'bg-warning-container/20 hover:bg-warning-container/35',
                    isCritical && r.outcome === 'blocked' && 'bg-critical-container/20 hover:bg-critical-container/35',
                    !isWarning && !(isCritical && r.outcome === 'blocked') && 'hover:bg-surface-container-low',
                  )}
                >
                  <div className="grid grid-cols-1 lg:grid-cols-[2fr_1.2fr_1.1fr_0.9fr_1.1fr_1.25fr_24px] gap-space-2 lg:gap-space-4 lg:items-center">
                    <div className="flex items-center justify-between lg:justify-start gap-space-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-space-2 flex-wrap">
                          <p className="font-title text-title-md text-on-surface">{r.merchant_name}</p>
                          {r.ap2_flow_mode === 'DIRECT' && (
                            <StatusBadge tone="neutral">AP2 HP</StatusBadge>
                          )}
                          {r.ap2_flow_mode === 'AUTONOMOUS' && (
                            <StatusBadge tone="neutral">AP2 HNP</StatusBadge>
                          )}
                          {r.ap2_status === 'VERIFIED' && (
                            <StatusBadge tone="teal">AP2 Verified</StatusBadge>
                          )}
                          {r.ap2_status === 'FAILED' && (
                            <StatusBadge tone="critical">AP2 Failed</StatusBadge>
                          )}
                        </div>
                        <p className="font-mono text-mono-sm text-on-surface-variant tabular-nums">{r.reference}</p>
                      </div>
                      <span className="lg:hidden font-mono text-mono-md text-on-surface tabular-nums">
                        {formatMinorAmount(r.requested_amount_paise, r.currency)}
                      </span>
                    </div>

                    <span className="font-body text-body-sm text-on-surface">{r.agent_name}</span>
                    <span className="font-body text-body-sm text-on-surface-variant">{r.mission_name}</span>
                    <span className="hidden lg:block font-mono text-mono-md text-on-surface tabular-nums">
                      {formatMinorAmount(r.requested_amount_paise, r.currency)}
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
                      {formatShortTimeIST(r.timestamp_iso)}
                    </span>
                    <div className="flex items-center justify-between lg:justify-start">
                      {r.outcome === 'blocked' ? (
                        <StatusBadge tone="critical">Blocked</StatusBadge>
                      ) : r.outcome === 'awaiting' && r.decision === 'ASK_USER' ? (
                        <StatusBadge tone="warning">Pending decision</StatusBadge>
                      ) : r.backend_state === 'UNKNOWN' ? (
                        <StatusBadge tone="warning">Unknown / reconcile</StatusBadge>
                      ) : r.outcome === 'completed' ? (
                        <StatusBadge tone="quiet">Completed</StatusBadge>
                      ) : r.outcome === 'cancelled' ? (
                        <StatusBadge tone="neutral">Cancelled</StatusBadge>
                      ) : r.outcome === 'failed' ? (
                        <StatusBadge tone="critical">Failed</StatusBadge>
                      ) : (
                        <StatusBadge tone="teal">Authorized</StatusBadge>
                      )}
                      <ChevronRight className="lg:hidden w-4 h-4 text-on-surface-variant" aria-hidden="true" />
                    </div>
                    <ChevronRight className="hidden lg:block w-4 h-4 text-on-surface-variant group-hover:text-on-surface" aria-hidden="true" />
                  </div>
                </Link>
              );
            })}
          </div>
        </section>
      )}

      <ExportEvidenceModal
        open={exportOpen}
        mode={mode}
        isAuthenticated={isAuthenticated}
        defaultFromDate={fromDate}
        defaultToDate={toDate}
        availableRecords={activity}
        filteredRecords={filtered}
        filters={{
          search,
          merchant: merchantFilter,
          assistant: assistantFilter,
          outcome: outcomeFilter,
        }}
        onClose={() => setExportOpen(false)}
      />
    </div>
  );
};

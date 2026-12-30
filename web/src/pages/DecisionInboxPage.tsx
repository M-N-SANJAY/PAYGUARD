import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { PageHeader } from '../components/ui/PageHeader';
import { StatusBadge } from '../components/ui/StatusBadge';
import { EmptyState } from '../components/ui/Feedback';
import { formatMinorAmount } from '../utils/money';
import { formatShortTimeIST } from '../utils/format';

export const DecisionInboxPage: React.FC = () => {
  const { pendingDecisions } = useApp();
  const [assistantFilter, setAssistantFilter] = useState('all');

  const assistantOptions = useMemo(
    () => Array.from(new Set(pendingDecisions.map((d) => d.agent_name))),
    [pendingDecisions],
  );

  const visible = useMemo(() => {
    if (assistantFilter === 'all') return pendingDecisions;
    return pendingDecisions.filter((d) => d.agent_name === assistantFilter);
  }, [pendingDecisions, assistantFilter]);

  return (
    <div className="flex flex-col gap-space-6">
      <PageHeader
        title="Decision inbox"
        description="Payment requests paused by PAYGUARD that genuinely await your one-time decision."
      />

      {assistantOptions.length > 1 && (
        <div className="flex items-center gap-space-3">
          <label htmlFor="inbox-assistant-filter" className="font-label text-label-md text-on-surface-variant">
            Assistant
          </label>
          <select
            id="inbox-assistant-filter"
            value={assistantFilter}
            onChange={(e) => setAssistantFilter(e.target.value)}
            className="px-space-3 py-space-1.5 rounded border border-outline bg-surface-container text-body-sm text-on-surface focus:border-primary focus:ring-primary"
          >
            <option value="all">All assistants</option>
            {assistantOptions.map((name) => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
        </div>
      )}

      {visible.length === 0 ? (
        <EmptyState
          title="No pending payment decisions"
          description="When an assistant request triggers price drift or requires step-up approval, it will appear here."
        />
      ) : (
        <section className="bg-surface-container border border-outline-variant rounded-lg divide-y divide-outline-variant">
          {visible.map((item) => (
            <Link
              key={item.tx_id}
              to={item.decision === 'BLOCK' ? `/security-block/${item.tx_id}` : `/decisions/${item.tx_id}`}
              className="group block p-space-6 hover:bg-surface-container-low transition-colors duration-state-change"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-space-4">
                <div className="flex flex-col gap-space-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-space-2">
                    <h2 className="font-title text-title-lg text-on-surface">{item.merchant_name}</h2>
                    {item.ap2_status === 'VERIFIED' && <StatusBadge tone="teal">AP2 Verified</StatusBadge>}
                    <StatusBadge tone="warning">Approval required</StatusBadge>
                  </div>
                  <p className="font-body text-body-md text-on-surface">{item.summary}</p>
                  <p className="font-body text-body-sm text-on-surface-variant">
                    {item.agent_name} · {item.mission_name} · {formatShortTimeIST(item.timestamp_iso)}
                  </p>
                </div>

                <div className="flex items-center justify-between sm:justify-end gap-space-6 shrink-0">
                  <div className="sm:text-right">
                    <span className="font-mono text-mono-lg text-on-surface tabular-nums block">
                      {formatMinorAmount(item.requested_amount_paise, item.currency)}
                    </span>
                    {item.quoted_amount_paise !== undefined && (
                      <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums block">
                        Quoted {formatMinorAmount(item.quoted_amount_paise, item.currency)}
                      </span>
                    )}
                  </div>
                  <ChevronRight className="w-5 h-5 text-on-surface-variant group-hover:text-on-surface" aria-hidden="true" />
                </div>
              </div>
            </Link>
          ))}
        </section>
      )}
    </div>
  );
};

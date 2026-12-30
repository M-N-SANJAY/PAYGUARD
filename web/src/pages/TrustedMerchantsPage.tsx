import React from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { PageHeader } from '../components/ui/PageHeader';
import { StatusBadge } from '../components/ui/StatusBadge';
import { EmptyState } from '../components/ui/Feedback';
import { formatDateOnly } from '../utils/format';

export const TrustedMerchantsPage: React.FC = () => {
  const { merchants, mode } = useApp();

  return (
    <div className="flex flex-col gap-space-6">
      <PageHeader
        title="Trusted merchants"
        description="Exact canonical domains and verification status used to prevent merchant impersonation and payee substitution."
      />

      {merchants.length === 0 ? (
        <EmptyState
          title="No trusted merchants onboarded yet"
          description={
            mode === 'live'
              ? 'No merchants are registered on this PAYGUARD gateway yet. Onboard verified merchants through the administrative merchant registry API.'
              : 'No merchants match the current view.'
          }
        />
      ) : (
        <section className="bg-surface-container border border-outline-variant rounded-lg overflow-hidden">
          <div className="hidden md:grid md:grid-cols-[1.6fr_1.4fr_1.1fr_1.4fr_1fr] gap-space-4 px-space-6 py-space-3 border-b border-outline-variant bg-surface-container-low">
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Merchant</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Exact domain</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Trust status</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">Associated Mission</span>
            <span className="font-label text-label-sm uppercase text-on-surface-variant text-right">Last seen</span>
          </div>

          <ul className="divide-y divide-outline-variant">
            {merchants.map((m) => (
              <li key={m.merchant_id} className="px-space-6 py-space-4">
                <div className="grid grid-cols-1 md:grid-cols-[1.6fr_1.4fr_1.1fr_1.4fr_1fr] gap-space-2 md:gap-space-4 md:items-center">
                  <div>
                    <p className="font-title text-title-md text-on-surface">{m.display_name}</p>
                    <p className="font-mono text-mono-sm text-on-surface-variant">{m.merchant_id}</p>
                  </div>
                  <div>
                    <p className="font-mono text-mono-md text-on-surface break-all">{m.canonical_domain}</p>
                    {m.allowed_subdomains.length > 0 && (
                      <p className="font-mono text-mono-sm text-on-surface-variant break-all">
                        {m.allowed_subdomains.join(', ')}
                      </p>
                    )}
                  </div>
                  <div>
                    <StatusBadge
                      tone={
                        m.verification_status === 'VERIFIED'
                          ? 'teal'
                          : m.verification_status === 'UNTRUSTED' || m.verification_status === 'REVOKED'
                            ? 'critical'
                            : 'warning'
                      }
                    >
                      {m.verification_status === 'VERIFIED'
                        ? 'Trusted'
                        : m.verification_status === 'UNTRUSTED'
                          ? 'Not trusted'
                          : m.verification_status === 'REVOKED'
                            ? 'Revoked'
                            : 'Pending'}
                    </StatusBadge>
                  </div>
                  <div className="font-body text-body-sm text-on-surface-variant">
                    {m.associated_mission_ids.length > 0 ? (
                      m.associated_mission_ids.map((id, i) => (
                        <Link key={id} to={`/missions/${id}`} className="text-primary hover:underline block">
                          {m.associated_mission_names[i] ?? id}
                        </Link>
                      ))
                    ) : (
                      'None'
                    )}
                  </div>
                  <div className="md:text-right font-mono text-mono-sm text-on-surface-variant tabular-nums">
                    {formatDateOnly(m.last_tx_iso)}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
};

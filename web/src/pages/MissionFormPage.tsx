import React, { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { missionService } from '../services/missionService';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { ErrorBanner } from '../components/ui/Feedback';
import {
  formatBpsPercent,
  formatMinorAmount,
  paiseToInputString,
  parseMajorToMinor,
} from '../utils/money';
import type { MissionView } from '../types/api';

export const MissionFormPage: React.FC = () => {
  const { missionId } = useParams<{ missionId?: string }>();
  const isEdit = Boolean(missionId);
  const navigate = useNavigate();
  const { missions, assistants, mode, upsertMission } = useApp();

  const existing = useMemo(
    () => (missionId ? missions.find((m) => m.mission_id === missionId) : undefined),
    [missionId, missions],
  );

  const [purpose, setPurpose] = useState(existing?.purpose ?? '');
  const [missionIdInput, setMissionIdInput] = useState(
    existing?.mission_id ?? `MIS_${Math.random().toString(36).slice(2, 8).toUpperCase()}`,
  );
  const [agentId, setAgentId] = useState(
    existing?.agent_id ?? assistants[0]?.agent_id ?? 'AGT_SHOPPING_ASSISTANT',
  );
  const [maxTotalInput, setMaxTotalInput] = useState(
    existing ? paiseToInputString(existing.max_total_paise) : '5000',
  );
  const [maxItemInput, setMaxItemInput] = useState(
    existing ? paiseToInputString(existing.max_item_price_paise) : '2500',
  );
  const [txPerDay, setTxPerDay] = useState(String(existing?.velocity_ask_after ?? 3));
  const [expiryDays, setExpiryDays] = useState('7');
  const [verifiedOnly, setVerifiedOnly] = useState(existing?.verified_merchants_only ?? true);
  const [firstTimeApproval, setFirstTimeApproval] = useState(
    existing?.first_time_merchant_requires_approval ?? true,
  );
  const [driftBps, setDriftBps] = useState(String(existing?.max_price_drift_bps ?? 300));
  const [currency, setCurrency] = useState(existing?.currency ?? 'INR');
  const [requireAp2, setRequireAp2] = useState(existing?.require_ap2_evidence ?? false);
  const [requireQuote, setRequireQuote] = useState(existing?.require_seller_quote ?? true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const parsedTotal = parseMajorToMinor(maxTotalInput, currency);
  const parsedItem = parseMajorToMinor(maxItemInput, currency);
  const parsedDriftBps = Number.parseInt(driftBps, 10);
  const parsedTxLimit = Number.parseInt(txPerDay, 10);
  const parsedExpiryDays = Number.parseInt(expiryDays, 10);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!purpose.trim()) {
      setError('Enter a clear Mission name.');
      return;
    }
    if (!isEdit && !/^[A-Za-z0-9_-]{3,64}$/.test(missionIdInput.trim())) {
      setError('Mission ID must be 3–64 characters (letters, numbers, hyphen, or underscore).');
      return;
    }
    if (!agentId.trim()) {
      setError('Select or enter a registered assistant ID.');
      return;
    }
    if (!parsedTotal.ok) {
      setError(`Maximum budget: ${parsedTotal.error}`);
      return;
    }
    if (!parsedItem.ok) {
      setError(`Max item price: ${parsedItem.error}`);
      return;
    }
    if (parsedItem.paise > parsedTotal.paise) {
      setError('Maximum per-item price cannot exceed the maximum total budget.');
      return;
    }
    if (!Number.isInteger(parsedTxLimit) || parsedTxLimit < 1 || parsedTxLimit > 50) {
      setError('Daily transaction frequency must be an integer between 1 and 50.');
      return;
    }
    if (!Number.isInteger(parsedDriftBps) || parsedDriftBps < 0 || parsedDriftBps > 2000) {
      setError('Price-drift threshold must be between 0% (0 bps) and 20% (2000 bps).');
      return;
    }
    if (!Number.isInteger(parsedExpiryDays) || parsedExpiryDays < 1 || parsedExpiryDays > 365) {
      setError('Expiry window must be between 1 and 365 days.');
      return;
    }

    setSaving(true);
    try {
      if (mode === 'live') {
        if (isEdit && existing) {
          const updated = await missionService.modifyMission(existing.mission_id, {
            purpose: purpose.trim(),
            max_total_paise: parsedTotal.paise,
            max_item_price_paise: parsedItem.paise,
            verified_merchants_only: verifiedOnly,
            first_time_merchant_requires_approval: firstTimeApproval,
            max_price_drift_bps: parsedDriftBps,
            require_ap2_evidence: requireAp2,
            require_seller_quote: requireQuote,
          });
          upsertMission(updated);
          navigate(`/missions/${updated.mission_id}`);
        } else {
          const created = await missionService.createMission({
            mission_id: missionIdInput.trim(),
            agent_id: agentId.trim(),
            purpose: purpose.trim(),
            currency,
            max_total_paise: parsedTotal.paise,
            max_item_price_paise: parsedItem.paise,
            max_qty_per_tx: 5,
            max_total_qty: Math.max(5, parsedTxLimit * parsedExpiryDays),
            verified_merchants_only: verifiedOnly,
            first_time_merchant_requires_approval: firstTimeApproval,
            max_price_drift_bps: parsedDriftBps,
            velocity_window_secs: 86400,
            velocity_ask_after: parsedTxLimit,
            velocity_block_after: parsedTxLimit + 2,
            expires_in_seconds: parsedExpiryDays * 86400,
            require_ap2_evidence: requireAp2,
            require_seller_quote: requireQuote,
          });
          upsertMission(created);
          navigate(`/missions/${created.mission_id}`);
        }
      } else {
        const now = new Date();
        const exp = new Date(now.getTime() + parsedExpiryDays * 86400 * 1000);
        const saved: MissionView = {
          mission_id: isEdit && existing ? existing.mission_id : missionIdInput.trim(),
          owner_user_id: 'fixture-user-ak',
          agent_id: agentId.trim(),
          purpose: purpose.trim(),
          current_version: isEdit && existing ? existing.current_version + 1 : 1,
          current_digest_hex: `fixture-digest-${Date.now()}`,
          approved: isEdit ? false : false,
          status: isEdit ? 'DRAFT' : 'DRAFT',
          currency,
          max_item_price_paise: parsedItem.paise,
          max_total_paise: parsedTotal.paise,
          spent_paise: existing?.spent_paise ?? 0,
          held_paise: existing?.held_paise ?? 0,
          max_qty_per_tx: existing?.max_qty_per_tx ?? 5,
          max_total_qty: existing?.max_total_qty ?? 30,
          qty_bought: existing?.qty_bought ?? 0,
          qty_held: existing?.qty_held ?? 0,
          verified_merchants_only: verifiedOnly,
          first_time_merchant_requires_approval: firstTimeApproval,
          max_price_drift_bps: parsedDriftBps,
          fee_policy: 'REQUIRE_APPROVAL_ON_UNDISCLOSED_FEE',
          velocity_window_secs: 86400,
          velocity_ask_after: parsedTxLimit,
          velocity_block_after: parsedTxLimit + 2,
          valid_from: existing?.valid_from ?? now.toISOString(),
          expires_at: exp.toISOString(),
          permit_ttl_secs: 300,
          require_ap2_evidence: requireAp2,
          require_seller_quote: requireQuote,
          created_at: existing?.created_at ?? now.toISOString(),
          updated_at: now.toISOString(),
        };
        upsertMission(saved);
        navigate(`/missions/${saved.mission_id}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save Mission.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="flex flex-col gap-space-6">
      <Link to={isEdit && existing ? `/missions/${existing.mission_id}` : '/missions'} className="inline-flex items-center gap-2 text-on-surface-variant hover:text-on-surface font-label text-label-md self-start">
        <ArrowLeft className="w-4 h-4" />
        <span>{isEdit ? 'Back to Mission' : 'Back to Missions'}</span>
      </Link>

      <PageHeader
        title={isEdit ? 'Edit mission' : 'Create mission'}
        description={
          isEdit
            ? 'Modifying a Mission creates a new draft version and invalidates prior approvals until re-approved.'
            : 'Define exact INR limits and merchant protections for an AI assistant. All amounts are sent as integer paise.'
        }
      />

      {error && <ErrorBanner message={error} />}

      <form onSubmit={handleSubmit} noValidate className="grid grid-cols-1 lg:grid-cols-12 gap-space-8 items-start">
        <div className="lg:col-span-7 bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-6">
          <div className="flex flex-col gap-space-1">
            <label htmlFor="mission-name" className="font-label text-label-md text-on-surface">
              Mission name
            </label>
            <input
              id="mission-name"
              type="text"
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              placeholder="Weekly groceries"
              required
              className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-on-surface text-body-md focus:border-primary focus:ring-primary"
            />
          </div>

          {!isEdit && (
            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-id" className="font-label text-label-md text-on-surface">
                Mission reference ID
              </label>
              <input
                id="mission-id"
                type="text"
                value={missionIdInput}
                onChange={(e) => setMissionIdInput(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
              />
            </div>
          )}

          <div className="flex flex-col gap-space-1">
            <label htmlFor="mission-agent" className="font-label text-label-md text-on-surface">
              Registered assistant
            </label>
            {assistants.length > 0 ? (
              <select
                id="mission-agent"
                value={agentId}
                disabled={isEdit}
                onChange={(e) => setAgentId(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-on-surface text-body-md focus:border-primary focus:ring-primary disabled:opacity-60"
              >
                {assistants.map((a) => (
                  <option key={a.agent_id} value={a.agent_id}>
                    {a.display_name} ({a.agent_id})
                  </option>
                ))}
              </select>
            ) : (
              <input
                id="mission-agent"
                type="text"
                value={agentId}
                disabled={isEdit}
                onChange={(e) => setAgentId(e.target.value)}
                placeholder="AGT_SHOPPING_ASSISTANT"
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-sm text-on-surface focus:border-primary focus:ring-primary"
              />
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-space-4">
            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-currency" className="font-label text-label-md text-on-surface">
                Currency
              </label>
              <select
                id="mission-currency"
                value={currency}
                disabled={isEdit}
                onChange={(e) => setCurrency(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-md text-on-surface focus:border-primary focus:ring-primary disabled:opacity-60"
              >
                <option value="INR">INR (₹)</option>
                <option value="USD">USD ($)</option>
                <option value="EUR">EUR (€)</option>
              </select>
            </div>

            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-max-total" className="font-label text-label-md text-on-surface">
                Maximum spending amount ({currency})
              </label>
              <input
                id="mission-max-total"
                type="text"
                inputMode="decimal"
                value={maxTotalInput}
                onChange={(e) => setMaxTotalInput(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-md text-on-surface tabular-nums focus:border-primary focus:ring-primary"
              />
            </div>

            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-max-item" className="font-label text-label-md text-on-surface">
                Maximum single-item price ({currency})
              </label>
              <input
                id="mission-max-item"
                type="text"
                inputMode="decimal"
                value={maxItemInput}
                onChange={(e) => setMaxItemInput(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-md text-on-surface tabular-nums focus:border-primary focus:ring-primary"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-space-4">
            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-frequency" className="font-label text-label-md text-on-surface">
                Max tx per day
              </label>
              <input
                id="mission-frequency"
                type="number"
                min={1}
                max={50}
                value={txPerDay}
                onChange={(e) => setTxPerDay(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-md text-on-surface tabular-nums focus:border-primary focus:ring-primary"
              />
            </div>

            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-expiry" className="font-label text-label-md text-on-surface">
                Expiry (days)
              </label>
              <input
                id="mission-expiry"
                type="number"
                min={1}
                max={365}
                value={expiryDays}
                onChange={(e) => setExpiryDays(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-md text-on-surface tabular-nums focus:border-primary focus:ring-primary"
              />
            </div>

            <div className="flex flex-col gap-space-1">
              <label htmlFor="mission-drift" className="font-label text-label-md text-on-surface">
                Price-drift limit (bps)
              </label>
              <input
                id="mission-drift"
                type="number"
                min={0}
                max={2000}
                step={50}
                value={driftBps}
                onChange={(e) => setDriftBps(e.target.value)}
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container font-mono text-mono-md text-on-surface tabular-nums focus:border-primary focus:ring-primary"
              />
              <span className="font-body text-body-sm text-on-surface-variant">
                {Number.isFinite(parsedDriftBps) ? formatBpsPercent(parsedDriftBps) : '—'} (300 bps = 3%)
              </span>
            </div>
          </div>

          <fieldset className="border-t border-outline-variant pt-space-4 flex flex-col gap-space-3">
            <legend className="font-label text-label-md text-on-surface mb-space-2">
              Merchant &amp; quote verification policy
            </legend>
            <label className="flex items-start gap-space-3 cursor-pointer">
              <input
                type="checkbox"
                checked={verifiedOnly}
                onChange={(e) => setVerifiedOnly(e.target.checked)}
                className="mt-1 rounded border-outline text-primary focus:ring-primary"
              />
              <span className="font-body text-body-sm text-on-surface">
                Require trusted verified merchants only
              </span>
            </label>
            <label className="flex items-start gap-space-3 cursor-pointer">
              <input
                type="checkbox"
                checked={firstTimeApproval}
                onChange={(e) => setFirstTimeApproval(e.target.checked)}
                className="mt-1 rounded border-outline text-primary focus:ring-primary"
              />
              <span className="font-body text-body-sm text-on-surface">
                Require step-up approval on first payment to a new merchant
              </span>
            </label>
            <label className="flex items-start gap-space-3 cursor-pointer">
              <input
                type="checkbox"
                checked={requireQuote}
                onChange={(e) => setRequireQuote(e.target.checked)}
                className="mt-1 rounded border-outline text-primary focus:ring-primary"
              />
              <span className="font-body text-body-sm text-on-surface">
                Require seller-signed quote matching checkout total
              </span>
            </label>
            <label className="flex items-start gap-space-3 cursor-pointer">
              <input
                type="checkbox"
                checked={requireAp2}
                onChange={(e) => setRequireAp2(e.target.checked)}
                className="mt-1 rounded border-outline text-primary focus:ring-primary"
              />
              <span className="font-body text-body-sm text-on-surface">
                Require Google AP2 signed order evidence
              </span>
            </label>
          </fieldset>

          <div className="flex flex-wrap items-center justify-end gap-space-3 pt-space-4 border-t border-outline-variant">
            <Link to={isEdit && existing ? `/missions/${existing.mission_id}` : '/missions'}>
              <Button variant="secondary" type="button">Cancel</Button>
            </Link>
            <Button variant="primary" type="submit" disabled={saving}>
              {saving ? 'Saving...' : isEdit ? 'Save draft version' : 'Create Mission draft'}
            </Button>
          </div>
        </div>

        {/* Live Editorial Policy Summary */}
        <aside className="lg:col-span-5 lg:sticky lg:top-20 bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4">
          <div>
            <span className="font-label text-label-sm uppercase text-on-surface-variant">
              Live policy summary
            </span>
            <h2 className="font-headline text-headline-md text-on-surface mt-space-1">
              {purpose.trim() || 'Untitled Mission'}
            </h2>
          </div>

          <dl className="divide-y divide-outline-variant text-body-sm">
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Assistant</dt>
              <dd className="text-on-surface font-medium">{agentId || '—'}</dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Maximum budget</dt>
              <dd className="font-mono text-on-surface tabular-nums">
                {parsedTotal.ok ? `${formatMinorAmount(parsedTotal.paise, currency)} (${parsedTotal.paise} ${currency === 'INR' ? 'paise' : currency === 'USD' || currency === 'EUR' ? 'cents' : 'minor'})` : 'Invalid'}
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Per-item limit</dt>
              <dd className="font-mono text-on-surface tabular-nums">
                {parsedItem.ok ? formatMinorAmount(parsedItem.paise, currency) : 'Invalid'}
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Transaction frequency</dt>
              <dd className="font-mono text-on-surface tabular-nums">
                Max {Number.isInteger(parsedTxLimit) && parsedTxLimit > 0 ? parsedTxLimit : '—'} per day
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Price-drift protection</dt>
              <dd className="font-mono text-on-surface tabular-nums">
                {Number.isFinite(parsedDriftBps) ? formatBpsPercent(parsedDriftBps) : '—'}
              </dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Trusted merchant policy</dt>
              <dd className="text-on-surface">{verifiedOnly ? 'Verified merchants only' : 'All merchants'}</dd>
            </div>
            <div className="py-space-2.5 flex justify-between gap-space-4">
              <dt className="text-on-surface-variant">Validity</dt>
              <dd className="font-mono text-on-surface tabular-nums">
                {Number.isInteger(parsedExpiryDays) && parsedExpiryDays > 0 ? `${parsedExpiryDays} days` : '—'}
              </dd>
            </div>
          </dl>

          <p className="font-body text-body-sm text-on-surface-variant border-t border-outline-variant pt-space-3">
            This summary previews your inputs only. KYNEX&apos;s backend and Rust engine remain authoritative for Mission validation and payment authorization.
          </p>
        </aside>
      </form>
    </div>
  );
};

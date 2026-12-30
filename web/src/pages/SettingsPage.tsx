import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import { authService } from '../services/authService';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { StatusBadge } from '../components/ui/StatusBadge';
import { ErrorBanner } from '../components/ui/Feedback';
import { formatTimestampIST } from '../utils/format';
import type { EnrollmentStatusResponse, WebAuthnCredentialRecord } from '../types/api';

export const SettingsPage: React.FC = () => {
  const { mode, setMode, user, session, isAuthenticated, refreshSession, logout, gatewayHealth } = useApp();
  const [credentials, setCredentials] = useState<WebAuthnCredentialRecord[]>([]);
  const [enrollmentStatus, setEnrollmentStatus] = useState<EnrollmentStatusResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    if (mode === 'live' && isAuthenticated) {
      authService
        .listCredentials()
        .then((list) => {
          if (active) setCredentials(list);
        })
        .catch(() => {
          if (active) setCredentials([]);
        });
      setEnrollmentStatus(null);
    } else if (mode === 'live' && !isAuthenticated) {
      setCredentials([]);
      authService
        .getEnrollmentStatus()
        .then((status) => {
          if (active) setEnrollmentStatus(status);
        })
        .catch(() => {
          if (active) setEnrollmentStatus(null);
        });
    } else {
      setCredentials([]);
      setEnrollmentStatus(null);
    }
    return () => {
      active = false;
    };
  }, [mode, isAuthenticated]);

  const handleRotate = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await authService.rotateSession();
      await refreshSession();
      setNotice('Session rotated cleanly. Previous bearer token is now invalid.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to rotate session.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddPasskey = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await authService.addPasskey();
      const updated = await authService.listCredentials();
      setCredentials(updated);
      setNotice('Additional passkey registered for your account.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register additional passkey.');
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeCredential = async (credId: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await authService.revokeCredential(credId);
      setCredentials((prev) => prev.map((c) => (c.id === credId ? updated : c)));
      setNotice('Passkey revoked.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke passkey.');
    } finally {
      setBusy(false);
    }
  };

  const needsInitialSetup = mode === 'live' && !isAuthenticated && enrollmentStatus !== null && !enrollmentStatus.initialized;

  return (
    <div className="flex flex-col gap-space-8">
      <PageHeader
        title="Settings"
        description="Manage your authenticated session, WebAuthn passkeys, and data source mode. Unsupported preferences are intentionally omitted."
      />

      {error && <ErrorBanner message={error} />}
      {notice && <ErrorBanner tone="info" message={notice} />}

      {/* Mode */}
      <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4">
        <h2 className="font-title text-title-lg text-on-surface">Data source mode</h2>
        <p className="font-body text-body-sm text-on-surface-variant">
          Switch between your live PAYGUARD gateway session and explicitly labelled development fixture preview data.
        </p>
        <div className="flex flex-wrap gap-space-3">
          <Button variant={mode === 'live' ? 'primary' : 'secondary'} onClick={() => setMode('live')}>
            Live gateway
          </Button>
          <Button variant={mode === 'dev_preview' ? 'warning' : 'secondary'} onClick={() => setMode('dev_preview')}>
            Development fixture preview
          </Button>
        </div>
        {gatewayHealth && (
          <p className="font-mono text-mono-sm text-on-surface-variant">
            Gateway: {gatewayHealth.gateway_status} · DB: {gatewayHealth.database_status ?? '—'} · Evidence: {gatewayHealth.evidence_store_status ?? '—'} · Worker: {gatewayHealth.worker_status ?? '—'}
          </p>
        )}
      </section>

      {/* Session */}
      <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4">
        <div className="flex items-center justify-between gap-space-3">
          <h2 className="font-title text-title-lg text-on-surface">Account &amp; session</h2>
          <StatusBadge tone={isAuthenticated ? 'teal' : 'neutral'}>
            {isAuthenticated ? 'Cookie-less Bearer session' : needsInitialSetup ? 'Setup required' : 'Not signed in'}
          </StatusBadge>
        </div>

        {isAuthenticated && session ? (
          <>
            <dl className="divide-y divide-outline-variant text-body-sm">
              {user && (
                <div className="py-space-2.5 flex justify-between gap-space-4">
                  <dt className="text-on-surface-variant">User</dt>
                  <dd className="text-on-surface">{user.display_name} ({user.username})</dd>
                </div>
              )}
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Session ID</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{session.session_id}</dd>
              </div>
              <div className="py-space-2.5 flex justify-between gap-space-4">
                <dt className="text-on-surface-variant">Expires</dt>
                <dd className="font-mono text-mono-sm text-on-surface">{formatTimestampIST(session.expires_at)}</dd>
              </div>
            </dl>
            <div className="flex flex-wrap gap-space-3 pt-space-2">
              <Button variant="secondary" disabled={busy} onClick={() => void handleRotate()}>
                Rotate session
              </Button>
              <Button variant="critical" disabled={busy} onClick={() => void logout()}>
                Sign out
              </Button>
            </div>
          </>
        ) : needsInitialSetup ? (
          <div className="flex flex-wrap items-center justify-between gap-space-3">
            <p className="font-body text-body-sm text-on-surface-variant">
              No consumer account is enrolled on this gateway yet. Set up the initial account with a WebAuthn passkey to enable live sign-in and authenticated evidence exports.
            </p>
            <Link to="/auth?mode=setup">
              <Button variant="primary">Set up initial account</Button>
            </Link>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-space-3">
            <p className="font-body text-body-sm text-on-surface-variant">
              {enrollmentStatus?.initialized
                ? 'Initial account setup is complete and public registration is closed. Sign in with your registered passkey to manage Missions and export evidence.'
                : 'Sign in with a WebAuthn passkey to manage live Missions and revoke assistant permissions.'}
            </p>
            <Link to="/auth">
              <Button variant="primary">Sign in with passkey</Button>
            </Link>
          </div>
        )}
      </section>

      {/* Passkeys */}
      <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4">
        <div className="flex flex-wrap items-center justify-between gap-space-3">
          <h2 className="font-title text-title-lg text-on-surface">WebAuthn passkeys</h2>
          {mode === 'live' && isAuthenticated && (
            <Button variant="secondary" size="sm" disabled={busy} onClick={() => void handleAddPasskey()}>
              Add passkey
            </Button>
          )}
        </div>
        {credentials.length === 0 ? (
          <p className="font-body text-body-sm text-on-surface-variant">
            {mode === 'live' && isAuthenticated
              ? 'No passkeys returned for this session.'
              : 'Sign in with live mode to list, add, and revoke registered passkeys.'}
          </p>
        ) : (
          <ul className="divide-y divide-outline-variant">
            {credentials.map((cred) => (
              <li key={cred.id} className="py-space-3 flex flex-col sm:flex-row sm:items-center justify-between gap-space-3">
                <div className="min-w-0">
                  <p className="font-mono text-mono-sm text-on-surface truncate">{cred.id}</p>
                  <p className="font-body text-body-sm text-on-surface-variant">
                    Added {formatTimestampIST(cred.created_at)}
                    {cred.revoked_at ? ` · Revoked ${formatTimestampIST(cred.revoked_at)}` : ''}
                  </p>
                </div>
                {cred.revoked_at ? (
                  <StatusBadge tone="critical">Revoked</StatusBadge>
                ) : (
                  <Button variant="secondary" size="sm" disabled={busy} onClick={() => void handleRevokeCredential(cred.id)}>
                    Revoke passkey
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
};

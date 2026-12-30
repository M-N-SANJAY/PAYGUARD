import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { KeyRound } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { authService, isWebAuthnSupported } from '../services/authService';
import type { EnrollmentStatusResponse } from '../types/api';
import { FocusedShell } from '../components/layout/FocusedShell';
import { Button } from '../components/ui/Button';
import { ErrorBanner } from '../components/ui/Feedback';

export const AuthPage: React.FC = () => {
  const { setAuthenticatedSession, setMode } = useApp();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const requestedSetup = searchParams.get('mode') === 'setup';

  const [enrollmentStatus, setEnrollmentStatus] = useState<EnrollmentStatusResponse | null>(null);
  const [tab, setTab] = useState<'login' | 'setup'>(requestedSetup ? 'setup' : 'login');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const webauthnOK = isWebAuthnSupported();

  useEffect(() => {
    let active = true;
    authService
      .getEnrollmentStatus()
      .then((status) => {
        if (!active) return;
        setEnrollmentStatus(status);
        if (!status.initialized) {
          setTab('setup');
        } else {
          setTab('login');
        }
      })
      .catch(() => {
        if (active) setEnrollmentStatus(null);
      });
    return () => {
      active = false;
    };
  }, []);

  const registrationClosed = enrollmentStatus !== null && enrollmentStatus.initialized;
  const effectiveTab: 'login' | 'setup' = registrationClosed ? 'login' : tab;

  const expectedRpId = enrollmentStatus?.rp_id ?? 'localhost';
  const showLoopbackIpWarning =
    typeof window !== 'undefined' &&
    window.location.hostname === '127.0.0.1' &&
    expectedRpId === 'localhost';
  const localhostUrl =
    typeof window !== 'undefined'
      ? `http://localhost:${window.location.port || '5173'}${window.location.pathname}${window.location.search}`
      : 'http://localhost:5173/auth';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!username.trim()) {
      setError('Enter your username.');
      return;
    }
    if (effectiveTab === 'setup' && !displayName.trim()) {
      setError('Enter your display name.');
      return;
    }
    setBusy(true);
    try {
      const res =
        effectiveTab === 'login'
          ? await authService.loginWithPasskey(username)
          : await authService.registerPasskey(username, displayName);
      setAuthenticatedSession(res.user, res.session, res.session_token);
      navigate('/');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <FocusedShell backTo="/" backLabel="Back to PAYGUARD">
      <div className="flex flex-col gap-space-2">
        <h1 className="font-headline text-headline-lg text-on-surface">
          {effectiveTab === 'setup' ? 'Set up PAYGUARD account' : 'Sign in to PAYGUARD'}
        </h1>
        <p className="font-body text-body-md text-on-surface-variant">
          {effectiveTab === 'setup'
            ? 'No consumer account exists yet. Create the initial account with a WebAuthn passkey; public registration closes automatically afterward.'
            : 'Use a WebAuthn passkey to start a short-lived, cookie-less Bearer session with your local PAYGUARD gateway.'}
        </p>
      </div>

      {showLoopbackIpWarning && (
        <ErrorBanner
          tone="warning"
          message={`WebAuthn rejects rp.id="localhost" on 127.0.0.1. Open ${localhostUrl} instead so your browser origin matches the Relying Party ID.`}
        />
      )}

      {!webauthnOK && (
        <ErrorBanner
          tone="warning"
          message="WebAuthn is not available in this browser context. You can still inspect the UI using Development Fixture Preview mode."
        />
      )}

      {error && <ErrorBanner message={error} />}

      <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-5">
        {!registrationClosed && (
          <div className="inline-flex rounded border border-outline-variant bg-surface-container-low p-1 gap-1 self-start">
            <button
              type="button"
              onClick={() => setTab('setup')}
              className={`px-space-4 py-1.5 rounded-sm font-label text-label-md ${
                effectiveTab === 'setup'
                  ? 'bg-surface-container text-on-surface border border-outline-variant'
                  : 'text-on-surface-variant'
              }`}
            >
              Initial account setup
            </button>
            <button
              type="button"
              onClick={() => setTab('login')}
              className={`px-space-4 py-1.5 rounded-sm font-label text-label-md ${
                effectiveTab === 'login'
                  ? 'bg-surface-container text-on-surface shadow-none border border-outline-variant'
                  : 'text-on-surface-variant'
              }`}
            >
              Sign in
            </button>
          </div>
        )}

        {registrationClosed && (
          <p className="font-body text-body-sm text-on-surface-variant">
            Initial account setup is complete. Public registration is disabled — to register an additional passkey, sign in first and open Settings.
          </p>
        )}

        <form onSubmit={handleSubmit} className="flex flex-col gap-space-4">
          <div className="flex flex-col gap-space-1">
            <label htmlFor="auth-username" className="font-label text-label-md text-on-surface">
              Username
            </label>
            <input
              id="auth-username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="alex.kumar"
              className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-on-surface text-body-md focus:border-primary focus:ring-primary"
            />
          </div>

          {effectiveTab === 'setup' && (
            <div className="flex flex-col gap-space-1">
              <label htmlFor="auth-display-name" className="font-label text-label-md text-on-surface">
                Display name
              </label>
              <input
                id="auth-display-name"
                type="text"
                autoComplete="name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Alex Kumar"
                className="w-full px-space-3 py-space-2 rounded border border-outline bg-surface-container text-on-surface text-body-md focus:border-primary focus:ring-primary"
              />
            </div>
          )}

          <Button type="submit" variant="primary" size="lg" disabled={busy || !webauthnOK}>
            <KeyRound className="w-4 h-4" aria-hidden="true" />
            <span>
              {busy
                ? 'Waiting for passkey...'
                : effectiveTab === 'login'
                  ? 'Continue with passkey'
                  : 'Create initial account & passkey'}
            </span>
          </Button>
        </form>

        <div className="border-t border-outline-variant pt-space-4 flex flex-col sm:flex-row sm:items-center justify-between gap-space-3">
          <p className="font-body text-body-sm text-on-surface-variant">
            No live gateway running? Preview all screens with labelled development fixtures.
          </p>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              setMode('dev_preview');
              navigate('/');
            }}
          >
            Explore with development fixtures
          </Button>
        </div>
      </section>
    </FocusedShell>
  );
};

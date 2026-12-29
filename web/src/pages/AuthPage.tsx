import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { KeyRound } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { authService, isWebAuthnSupported } from '../services/authService';
import { FocusedShell } from '../components/layout/FocusedShell';
import { Button } from '../components/ui/Button';
import { ErrorBanner } from '../components/ui/Feedback';

export const AuthPage: React.FC = () => {
  const { setAuthenticatedSession, setMode } = useApp();
  const navigate = useNavigate();

  const [tab, setTab] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const webauthnOK = isWebAuthnSupported();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!username.trim()) {
      setError('Enter your username.');
      return;
    }
    if (tab === 'register' && !displayName.trim()) {
      setError('Enter your display name.');
      return;
    }
    setBusy(true);
    try {
      const res =
        tab === 'login'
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
          Sign in to PAYGUARD
        </h1>
        <p className="font-body text-body-md text-on-surface-variant">
          Use a WebAuthn passkey to start a short-lived, cookie-less Bearer session with your local PAYGUARD gateway.
        </p>
      </div>

      {!webauthnOK && (
        <ErrorBanner
          tone="warning"
          message="WebAuthn is not available in this browser context. You can still inspect the UI using Development Fixture Preview mode."
        />
      )}

      {error && <ErrorBanner message={error} />}

      <section className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-5">
        <div className="inline-flex rounded border border-outline-variant bg-surface-container-low p-1 gap-1 self-start">
          <button
            type="button"
            onClick={() => setTab('login')}
            className={`px-space-4 py-1.5 rounded-sm font-label text-label-md ${
              tab === 'login' ? 'bg-surface-container text-on-surface shadow-none border border-outline-variant' : 'text-on-surface-variant'
            }`}
          >
            Sign in
          </button>
          <button
            type="button"
            onClick={() => setTab('register')}
            className={`px-space-4 py-1.5 rounded-sm font-label text-label-md ${
              tab === 'register' ? 'bg-surface-container text-on-surface border border-outline-variant' : 'text-on-surface-variant'
            }`}
          >
            Register passkey
          </button>
        </div>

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

          {tab === 'register' && (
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
            <span>{busy ? 'Waiting for passkey...' : tab === 'login' ? 'Continue with passkey' : 'Create passkey'}</span>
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

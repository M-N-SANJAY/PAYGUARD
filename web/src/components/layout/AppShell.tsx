import React, { useEffect, useState } from 'react';
import { NavLink, useLocation, Link } from 'react-router-dom';
import {
  LayoutDashboard,
  Flag,
  Bot,
  Store,
  ReceiptText,
  ShieldCheck,
  SlidersHorizontal,
  Menu,
  X,
  LogIn,
} from 'lucide-react';
import { useApp } from '../../context/AppContext';
import { cn } from '../../utils/cn';

const NAV_OVERVIEW = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/missions', label: 'Missions', icon: Flag, end: false },
  { to: '/assistants', label: 'Connected assistants', icon: Bot, end: false },
  { to: '/merchants', label: 'Trusted merchants', icon: Store, end: false },
  { to: '/activity', label: 'Activity', icon: ReceiptText, end: false },
  { to: '/protection', label: 'Protection center', icon: ShieldCheck, end: false },
];

function pageTitleForPath(pathname: string): string {
  if (pathname === '/') return 'Overview';
  if (pathname.startsWith('/missions/new')) return 'Create mission';
  if (pathname.includes('/edit')) return 'Edit mission';
  if (pathname.startsWith('/missions')) return 'Missions';
  if (pathname.startsWith('/assistants')) return 'Connected assistants';
  if (pathname.startsWith('/merchants')) return 'Trusted merchants';
  if (pathname.startsWith('/decisions')) return 'Decision inbox';
  if (pathname.startsWith('/activity/')) return 'Transaction detail';
  if (pathname.startsWith('/activity')) return 'Activity';
  if (pathname.startsWith('/protection')) return 'Protection center';
  if (pathname.startsWith('/settings')) return 'Settings';
  if (pathname.startsWith('/auth')) return 'Sign in';
  return 'PAYGUARD';
}

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { mode, user, isAuthenticated, pendingDecisions, assistants, sessionExpiredMessage, clearSessionExpiredMessage } =
    useApp();
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const activeAssistantsCount = assistants.filter((a) => a.authority_status === 'ACTIVE').length;
  const initials = user?.display_name
    ? user.display_name
        .split(/\s+/)
        .slice(0, 2)
        .map((p) => p[0]?.toUpperCase())
        .join('')
    : mode === 'dev_preview'
      ? 'DF'
      : 'PG';

  const currentLabel = pageTitleForPath(location.pathname);

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-surface text-on-surface">
      {mobileOpen && (
        <div
          className="fixed inset-0 bg-on-surface/25 z-30 lg:hidden"
          aria-hidden="true"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Fixed Left Sidebar (~232px) */}
      <aside
        aria-label="Primary navigation"
        className={cn(
          'fixed inset-y-0 left-0 z-40 w-[232px] min-h-screen bg-surface-container-low border-r border-outline-variant flex flex-col justify-between transition-transform duration-surface-enter ease-surface-enter shrink-0',
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0',
        )}
      >
        <div>
          <div className="h-14 px-space-6 flex items-center justify-between border-b border-outline-variant">
            <Link to="/" className="flex items-center gap-space-2 rounded-sm">
              <span className="w-2 h-4 bg-restrained-teal rounded-sm inline-block" aria-hidden="true" />
              <span className="font-title text-title-lg tracking-tight text-on-surface font-semibold">
                PAYGUARD
              </span>
            </Link>
            <button
              type="button"
              aria-label="Close navigation"
              onClick={() => setMobileOpen(false)}
              className="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <nav className="px-space-3 py-space-6 flex flex-col gap-space-6" aria-label="Main menu">
            <div>
              <p className="font-label text-label-sm uppercase text-on-surface-variant px-space-3 mb-space-2">
                Overview
              </p>
              <ul className="flex flex-col gap-space-1">
                {NAV_OVERVIEW.map((item) => {
                  const Icon = item.icon;
                  const showBadge = item.to === '/activity' && pendingDecisions.length > 0;
                  return (
                    <li key={item.to}>
                      <NavLink
                        to={item.to}
                        end={item.end}
                        className={({ isActive }) =>
                          cn(
                            'flex items-center justify-between gap-space-2 px-space-3 py-space-2 rounded transition-colors duration-state-change text-body-md',
                            isActive
                              ? 'bg-surface-container text-on-surface font-medium border border-outline-variant'
                              : 'text-on-surface-variant border border-transparent hover:bg-surface-container-high hover:text-on-surface',
                          )
                        }
                      >
                        {({ isActive }) => (
                          <>
                            <span className="flex items-center gap-space-3 min-w-0">
                              <Icon
                                className={cn('w-[18px] h-[18px] shrink-0', isActive && 'text-restrained-teal')}
                                aria-hidden="true"
                              />
                              <span className="truncate">{item.label}</span>
                            </span>
                            {showBadge && (
                              <span
                                aria-label={`${pendingDecisions.length} pending payment decisions`}
                                className="font-mono text-mono-sm px-space-2 py-0.5 rounded-sm bg-warning-container text-on-warning-container tabular-nums"
                              >
                                {pendingDecisions.length}
                              </span>
                            )}
                          </>
                        )}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>

            <div>
              <p className="font-label text-label-sm uppercase text-on-surface-variant px-space-3 mb-space-2">
                Preferences
              </p>
              <ul className="flex flex-col gap-space-1">
                <li>
                  <NavLink
                    to="/settings"
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-space-3 px-space-3 py-space-2 rounded transition-colors duration-state-change text-body-md',
                        isActive
                          ? 'bg-surface-container text-on-surface font-medium border border-outline-variant'
                          : 'text-on-surface-variant border border-transparent hover:bg-surface-container-high hover:text-on-surface',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <SlidersHorizontal
                          className={cn('w-[18px] h-[18px] shrink-0', isActive && 'text-restrained-teal')}
                          aria-hidden="true"
                        />
                        <span>Settings</span>
                      </>
                    )}
                  </NavLink>
                </li>
              </ul>
            </div>
          </nav>
        </div>

        <div className="p-space-4 border-t border-outline-variant">
          <div className="flex items-center gap-space-2">
            <span className="w-2 h-2 rounded-full bg-restrained-teal shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-on-surface">
              {mode === 'dev_preview' ? 'Fixture preview' : 'Protection active'}
            </span>
          </div>
          <p className="font-body text-body-sm text-on-surface-variant mt-space-1">
            {activeAssistantsCount} {activeAssistantsCount === 1 ? 'assistant' : 'assistants'} with active authority
          </p>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 lg:pl-[232px] flex flex-col min-w-0">
        <header className="sticky top-0 z-20 h-14 bg-surface/95 border-b border-outline-variant px-space-4 sm:px-space-6 lg:px-space-12 flex items-center justify-between gap-space-4">
          <div className="flex items-center gap-space-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden inline-flex items-center justify-center w-9 h-9 rounded text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface"
            >
              <Menu className="w-5 h-5" aria-hidden="true" />
            </button>
            <span className="font-label text-label-lg text-on-surface truncate">{currentLabel}</span>
            {pendingDecisions.length > 0 && (
              <>
                <span className="text-outline hidden sm:inline" aria-hidden="true">
                  /
                </span>
                <Link
                  to="/decisions"
                  className="hidden sm:inline-flex items-center gap-space-2 text-on-surface-variant hover:text-on-surface transition-colors duration-state-change"
                >
                  <span className="w-1.5 h-1.5 rounded-full bg-warning" aria-hidden="true" />
                  <span className="font-label text-label-md">
                    {pendingDecisions.length}{' '}
                    {pendingDecisions.length === 1 ? 'payment awaiting review' : 'payments awaiting review'}
                  </span>
                </Link>
              </>
            )}
          </div>

          <div className="flex items-center gap-space-3 shrink-0">
            <span
              className={cn(
                'font-mono text-mono-sm px-space-2 py-space-1 rounded-sm border whitespace-nowrap',
                mode === 'dev_preview'
                  ? 'bg-warning-container/60 border-warning/50 text-on-warning-container'
                  : 'bg-surface-container border-outline-variant text-on-surface-variant',
              )}
            >
              {mode === 'dev_preview' ? 'Dev fixtures · INR' : 'Live · INR'}
            </span>
            {mode === 'live' && !isAuthenticated ? (
              <Link
                to="/auth"
                className="inline-flex items-center gap-1.5 font-label text-label-md text-primary hover:text-on-primary-container px-space-2 py-1 rounded border border-outline-variant bg-surface-container"
              >
                <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sign in</span>
              </Link>
            ) : (
              <Link
                to="/settings"
                aria-label="Account and settings"
                className="w-7 h-7 rounded bg-surface-container border border-outline-variant flex items-center justify-center font-label text-label-md text-on-surface hover:bg-surface-container-high"
              >
                {initials}
              </Link>
            )}
          </div>
        </header>

        {mode === 'dev_preview' && (
          <div className="bg-surface-container-low border-b border-outline-variant px-space-4 sm:px-space-6 lg:px-space-12 py-space-2 flex flex-wrap items-center justify-between gap-space-2">
            <p className="font-body text-body-sm text-on-surface-variant">
              <strong className="font-medium text-on-surface">Development fixture preview</strong> — sample records for UI inspection, not real account activity.
            </p>
            <Link
              to="/auth"
              className="font-label text-label-md text-primary hover:underline whitespace-nowrap"
            >
              Connect live gateway
            </Link>
          </div>
        )}

        {sessionExpiredMessage && (
          <div className="bg-warning-container/70 border-b border-warning/50 px-space-4 sm:px-space-6 lg:px-space-12 py-space-2 flex items-center justify-between gap-space-3">
            <p className="font-body text-body-sm text-on-warning-container">{sessionExpiredMessage}</p>
            <div className="flex items-center gap-space-3">
              <Link to="/auth" className="font-label text-label-md text-on-warning-container underline">
                Sign in
              </Link>
              <button
                type="button"
                onClick={clearSessionExpiredMessage}
                className="text-on-warning-container hover:text-on-surface"
                aria-label="Dismiss session notice"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        <main className="flex-1 w-full max-w-[1200px] mx-auto px-space-4 sm:px-space-6 lg:px-space-12 py-space-8 flex flex-col gap-space-8 min-w-0">
          {children}
        </main>
      </div>
    </div>
  );
};

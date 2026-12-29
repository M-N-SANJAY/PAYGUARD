import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { useApp } from '../../context/AppContext';

export const FocusedShell: React.FC<{
  backTo: string;
  backLabel: string;
  children: React.ReactNode;
}> = ({ backTo, backLabel, children }) => {
  const { mode } = useApp();
  return (
    <div className="min-h-screen flex flex-col bg-surface text-on-surface">
      <header className="sticky top-0 z-20 h-14 bg-surface-container-low border-b border-outline-variant">
        <div className="max-w-[760px] mx-auto h-full px-space-4 sm:px-space-6 flex items-center justify-between gap-space-4">
          <Link
            to={backTo}
            className="inline-flex items-center gap-space-2 text-on-surface-variant hover:text-on-surface transition-colors duration-state-change rounded-sm py-space-1"
          >
            <ArrowLeft className="w-4 h-4" aria-hidden="true" />
            <span className="font-label text-label-lg">{backLabel}</span>
          </Link>

          <div className="flex items-center gap-space-3">
            <span className="hidden sm:inline-flex font-mono text-mono-sm px-space-2 py-0.5 rounded-sm bg-surface-container border border-outline-variant text-on-surface-variant">
              {mode === 'dev_preview' ? 'Dev fixtures · INR' : 'Live · INR'}
            </span>
            <Link to="/" className="flex items-center gap-space-2 rounded-sm">
              <span className="w-2 h-4 bg-restrained-teal rounded-sm inline-block" aria-hidden="true" />
              <span className="font-title text-title-lg tracking-tight text-on-surface font-semibold">
                PAYGUARD
              </span>
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full max-w-[760px] mx-auto px-space-4 sm:px-space-6 py-space-8 flex flex-col gap-space-6">
        {children}
      </main>
    </div>
  );
};

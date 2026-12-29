import React from 'react';
import { AlertCircle, Info, Loader2 } from 'lucide-react';
import { cn } from '../../utils/cn';

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="bg-surface-container border border-outline-variant rounded-lg p-space-8 text-center flex flex-col items-center gap-space-3">
    <h2 className="font-title text-title-lg text-on-surface">{title}</h2>
    <p className="font-body text-body-md text-on-surface-variant max-w-[48ch]">{description}</p>
    {action && <div className="mt-space-2">{action}</div>}
  </div>
);

export const ErrorBanner: React.FC<{
  title?: string;
  message: string;
  tone?: 'critical' | 'warning' | 'info';
  action?: React.ReactNode;
  className?: string;
}> = ({ title, message, tone = 'critical', action, className }) => {
  const styles = {
    critical: 'bg-critical-container/60 border-critical/40 text-on-critical-container',
    warning: 'bg-warning-container/70 border-warning/50 text-on-warning-container',
    info: 'bg-surface-container-low border-outline-variant text-on-surface',
  }[tone];

  return (
    <div
      role={tone === 'critical' ? 'alert' : 'status'}
      className={cn('rounded border px-space-4 py-space-3 flex flex-col sm:flex-row sm:items-center justify-between gap-space-3', styles, className)}
    >
      <div className="flex items-start gap-space-3">
        {tone === 'info' ? (
          <Info className="w-4 h-4 mt-0.5 shrink-0 text-primary" aria-hidden="true" />
        ) : (
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
        )}
        <div className="min-w-0">
          {title && <p className="font-label text-label-lg font-medium">{title}</p>}
          <p className="font-body text-body-sm">{message}</p>
        </div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
};

export const LoadingState: React.FC<{ label?: string }> = ({ label = 'Loading...' }) => (
  <div role="status" className="py-space-12 flex items-center justify-center gap-space-3 text-on-surface-variant">
    <Loader2 className="w-4 h-4 animate-spin text-primary" aria-hidden="true" />
    <span className="font-body text-body-md">{label}</span>
  </div>
);

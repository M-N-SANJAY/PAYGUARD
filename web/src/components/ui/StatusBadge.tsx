import React from 'react';
import { cn } from '../../utils/cn';

export type BadgeTone = 'neutral' | 'teal' | 'warning' | 'critical' | 'quiet';

export const StatusBadge: React.FC<{
  tone?: BadgeTone;
  children: React.ReactNode;
  className?: string;
}> = ({ tone = 'neutral', children, className }) => {
  const toneClasses: Record<BadgeTone, string> = {
    // Healthy / ordinary states stay visually quiet per DESIGN.md
    quiet: 'text-on-surface-variant bg-transparent px-0 py-0',
    neutral: 'bg-surface-container-high text-on-surface-variant px-space-2 py-0.5 rounded-sm',
    teal: 'bg-primary-container text-on-primary-container px-space-2 py-0.5 rounded-sm',
    warning: 'bg-warning-container text-on-warning-container px-space-2 py-0.5 rounded-sm',
    critical: 'bg-critical-container text-on-critical-container px-space-2 py-0.5 rounded-sm',
  };

  return (
    <span className={cn('inline-flex items-center gap-1.5 font-label text-label-md whitespace-nowrap', toneClasses[tone], className)}>
      {children}
    </span>
  );
};

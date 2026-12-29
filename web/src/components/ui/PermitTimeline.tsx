import React from 'react';
import { Check, AlertCircle, XCircle } from 'lucide-react';
import type { PermitStageItem } from '../../types/domain';
import { formatTimestampIST } from '../../utils/format';
import { cn } from '../../utils/cn';

export const PermitTimeline: React.FC<{
  stages: PermitStageItem[];
  subtitle?: string;
}> = ({ stages, subtitle }) => {
  const completedCount = stages.filter((s) => s.status === 'completed').length;
  const blockedStage = stages.find((s) => s.status === 'blocked');

  return (
    <section
      aria-labelledby="permit-lifecycle-heading"
      className="bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-6"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-space-2">
        <div>
          <h2 id="permit-lifecycle-heading" className="font-headline text-headline-md text-on-surface">
            Permit lifecycle
          </h2>
          {subtitle && (
            <p className="font-body text-body-sm text-on-surface-variant mt-space-1">{subtitle}</p>
          )}
        </div>
        <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums shrink-0">
          {blockedStage ? 'Stopped before issuance' : `${completedCount} of 4 completed`}
        </span>
      </div>

      <ol className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-space-4">
        {stages.map((stage, idx) => {
          const isCompleted = stage.status === 'completed';
          const isActive = stage.status === 'active';
          const isBlocked = stage.status === 'blocked';

          return (
            <li
              key={stage.key}
              data-stage-key={stage.key}
              data-stage-status={stage.status}
              className={cn(
                'p-space-4 rounded border flex flex-col gap-space-2',
                isCompleted && 'bg-surface-container-low border-outline-variant',
                isActive && 'bg-primary-container/45 border-primary',
                isBlocked && 'bg-critical-container/40 border-critical',
                !isCompleted && !isActive && !isBlocked && 'bg-surface-container border-outline-variant',
              )}
            >
              <div className="flex items-center justify-between gap-space-2">
                <span className="inline-flex items-center gap-space-2 min-w-0">
                  <span
                    className={cn(
                      'w-6 h-6 rounded-full flex items-center justify-center shrink-0',
                      isCompleted && 'bg-restrained-teal text-on-primary',
                      isActive && 'border-2 border-primary bg-surface-container',
                      isBlocked && 'bg-critical text-on-critical',
                      !isCompleted && !isActive && !isBlocked && 'border border-outline bg-surface-container-low',
                    )}
                    aria-hidden="true"
                  >
                    {isCompleted && <Check className="w-3.5 h-3.5" />}
                    {isActive && <span className="w-2 h-2 rounded-full bg-primary" />}
                    {isBlocked && <XCircle className="w-3.5 h-3.5" />}
                    {!isCompleted && !isActive && !isBlocked && (
                      <span className="text-[11px] font-mono text-on-surface-variant">{idx + 1}</span>
                    )}
                  </span>
                  <span
                    className={cn(
                      'font-title text-title-md truncate',
                      isCompleted || isActive ? 'text-on-surface' : isBlocked ? 'text-on-critical-container' : 'text-on-surface-variant',
                    )}
                  >
                    {stage.label}
                  </span>
                </span>
              </div>

              <span
                className={cn(
                  'font-label text-label-md',
                  isCompleted && 'text-primary',
                  isActive && 'text-on-primary-container',
                  isBlocked && 'text-critical',
                  !isCompleted && !isActive && !isBlocked && 'text-on-surface-variant',
                )}
              >
                {isCompleted ? 'Completed' : isActive ? 'Current' : isBlocked ? 'Blocked' : 'Upcoming'}
              </span>

              <p className="font-body text-body-sm text-on-surface-variant">{stage.description}</p>

              <div className="mt-auto pt-space-1">
                {stage.timestamp ? (
                  <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
                    {formatTimestampIST(stage.timestamp)}
                  </span>
                ) : stage.note ? (
                  <span className="inline-flex items-center gap-1 font-body text-body-sm text-on-surface-variant">
                    {isBlocked && <AlertCircle className="w-3.5 h-3.5 text-critical shrink-0" aria-hidden="true" />}
                    {stage.note}
                  </span>
                ) : (
                  <span className="font-body text-body-sm text-on-surface-variant">Not reached</span>
                )}
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
};

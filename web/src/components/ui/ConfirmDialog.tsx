import React from 'react';
import { Button } from './Button';

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  confirmVariant?: 'primary' | 'critical' | 'dark';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  open,
  title,
  description,
  confirmLabel,
  cancelLabel = 'Cancel',
  confirmVariant = 'critical',
  busy = false,
  onConfirm,
  onCancel,
}) => {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-on-surface/35 p-space-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <div className="w-full max-w-md bg-surface-container border border-outline-variant rounded-lg p-space-6 flex flex-col gap-space-4">
        <div>
          <h2 id="confirm-dialog-title" className="font-headline text-headline-md text-on-surface">
            {title}
          </h2>
          <p className="font-body text-body-md text-on-surface-variant mt-space-2">{description}</p>
        </div>
        <div className="flex flex-col-reverse sm:flex-row justify-end gap-space-3 pt-space-2 border-t border-outline-variant">
          <Button variant="secondary" onClick={onCancel} disabled={busy}>
            {cancelLabel}
          </Button>
          <Button variant={confirmVariant} onClick={onConfirm} disabled={busy}>
            {busy ? 'Processing...' : confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
};

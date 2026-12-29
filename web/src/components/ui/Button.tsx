import React from 'react';
import { cn } from '../../utils/cn';

export type ButtonVariant = 'primary' | 'secondary' | 'dark' | 'warning' | 'critical' | 'ghost';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: 'sm' | 'md' | 'lg';
}

const variantClasses: Record<ButtonVariant, string> = {
  primary:
    'bg-primary text-on-primary border border-primary hover:bg-on-primary-container focus-visible:ring-primary',
  secondary:
    'bg-surface-container text-on-surface border border-outline hover:bg-surface-container-high focus-visible:ring-primary',
  dark: 'bg-on-surface text-surface border border-on-surface hover:bg-on-surface/90 focus-visible:ring-primary',
  warning:
    'bg-warning-container/70 text-on-warning-container border border-warning hover:bg-warning-container focus-visible:ring-warning',
  critical:
    'bg-critical text-on-critical border border-critical hover:bg-critical/90 focus-visible:ring-critical',
  ghost:
    'bg-transparent text-on-surface-variant border border-transparent hover:bg-surface-container-high hover:text-on-surface focus-visible:ring-primary',
};

const sizeClasses: Record<NonNullable<ButtonProps['size']>, string> = {
  sm: 'px-space-3 py-1.5 text-label-md',
  md: 'px-space-4 py-space-2 text-label-lg',
  lg: 'px-space-6 py-space-3 text-label-lg',
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = 'secondary', size = 'md', className, type = 'button', ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(
        'inline-flex items-center justify-center gap-space-2 rounded font-label font-medium transition-colors duration-state-change focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-1 disabled:opacity-50 disabled:cursor-not-allowed min-h-[38px]',
        variantClasses[variant],
        sizeClasses[size],
        className,
      )}
      {...props}
    />
  ),
);
Button.displayName = 'Button';

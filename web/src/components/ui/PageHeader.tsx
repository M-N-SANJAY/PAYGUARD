import React from 'react';

interface PageHeaderProps {
  title: string;
  description?: string;
  actions?: React.ReactNode;
}

export const PageHeader: React.FC<PageHeaderProps> = ({ title, description, actions }) => (
  <section className="flex flex-col sm:flex-row sm:items-end justify-between gap-space-4 border-b border-outline-variant pb-space-6">
    <div className="min-w-0">
      <h1 className="font-headline text-headline-lg text-on-surface">{title}</h1>
      {description && (
        <p className="font-body text-body-md text-on-surface-variant mt-space-1 max-w-[68ch]">
          {description}
        </p>
      )}
    </div>
    {actions && <div className="flex flex-wrap items-center gap-space-3 shrink-0">{actions}</div>}
  </section>
);

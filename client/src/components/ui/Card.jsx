import { cn } from '../../lib/utils';

export function Card({ className, ...props }) {
  return (
    <div
      className={cn(
        'rounded-xl border border-border bg-card shadow-sm',
        className
      )}
      {...props}
    />
  );
}

export function CardHeader({ className, ...props }) {
  return (
    <div
      className={cn('flex items-center justify-between gap-2 px-4 py-3 border-b border-border', className)}
      {...props}
    />
  );
}

export function CardTitle({ className, ...props }) {
  return (
    <span
      className={cn('text-xs font-bold uppercase tracking-widest text-muted', className)}
      {...props}
    />
  );
}

export function CardContent({ className, ...props }) {
  return <div className={cn('p-4', className)} {...props} />;
}

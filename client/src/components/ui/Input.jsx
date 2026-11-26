import { cn } from '../../lib/utils';

export function Input({ className, ...props }) {
  return (
    <input
      className={cn(
        'w-full rounded-lg border border-border bg-background px-3 py-2 text-sm text-foreground',
        'placeholder:text-muted',
        'focus:outline-none focus:ring-2 focus:ring-primary/60 focus:border-primary/60',
        'disabled:opacity-50 disabled:cursor-not-allowed',
        'transition-colors duration-150',
        className
      )}
      {...props}
    />
  );
}

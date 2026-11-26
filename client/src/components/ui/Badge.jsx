import { cva } from 'class-variance-authority';
import { cn } from '../../lib/utils';

const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold tracking-wide',
  {
    variants: {
      variant: {
        success: 'border-success/30 bg-success/10 text-success',
        danger:  'border-danger/30  bg-danger/10  text-danger',
        warning: 'border-warning/30 bg-warning/10 text-warning',
        info:    'border-primary/30 bg-primary/10 text-primary',
        muted:   'border-border     bg-card        text-muted',
      },
    },
    defaultVariants: { variant: 'info' },
  }
);

export function Badge({ className, variant, ...props }) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}

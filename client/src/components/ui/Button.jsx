import { forwardRef } from 'react';
import { cva } from 'class-variance-authority';
import { cn } from '../../lib/utils';

const buttonVariants = cva(
  [
    'inline-flex items-center justify-center gap-2 select-none cursor-pointer',
    'rounded-lg font-semibold tracking-wide transition-all duration-150',
    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/70 focus-visible:ring-offset-1 focus-visible:ring-offset-background',
    'disabled:opacity-50 disabled:cursor-not-allowed disabled:active:scale-100',
  ],
  {
    variants: {
      variant: {
        default:
          'bg-primary text-white hover:bg-primary/85 active:scale-[.98] disabled:hover:bg-primary',
        outline:
          'border border-border bg-transparent text-foreground hover:bg-white/5 active:bg-white/10 disabled:text-muted disabled:hover:bg-transparent',
        destructive:
          'bg-danger text-white hover:bg-danger/85 active:scale-[.98] disabled:hover:bg-danger',
        'destructive-outline':
          'border border-danger/60 text-danger bg-transparent hover:bg-danger hover:text-white transition-colors active:scale-[.98] disabled:border-border disabled:text-muted disabled:hover:bg-transparent disabled:hover:text-muted',
        ghost:
          'text-muted bg-transparent hover:bg-white/5 hover:text-foreground disabled:hover:bg-transparent disabled:hover:text-muted',
        success:
          'bg-success text-white hover:bg-success/85 active:scale-[.98] disabled:hover:bg-success',
      },
      size: {
        sm:   'h-7  px-3   text-xs',
        md:   'h-9  px-4   text-sm',
        lg:   'h-11 px-6   text-base',
        icon: 'h-8  w-8    p-0 text-sm',
      },
    },
    defaultVariants: { variant: 'default', size: 'md' },
  }
);

export const Button = forwardRef(function Button(
  { className, variant, size, ...props },
  ref
) {
  return (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
});

export { buttonVariants };

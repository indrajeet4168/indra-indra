import * as TabsPrimitive from '@radix-ui/react-tabs';
import { cn } from '../../lib/utils';

export const Tabs = TabsPrimitive.Root;

export function TabsList({ className, ...props }) {
  return (
    <TabsPrimitive.List
      className={cn(
        'flex h-11 border-b border-border bg-card shrink-0',
        className
      )}
      {...props}
    />
  );
}

export function TabsTrigger({ className, ...props }) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        'flex-1 px-4 h-full flex items-center justify-center text-xs font-semibold uppercase tracking-wider text-muted',
        'border-b-2 border-transparent transition-colors duration-150',
        'hover:text-foreground',
        'data-[state=active]:border-primary data-[state=active]:text-primary',
        'focus-visible:outline-none focus-visible:ring-inset focus-visible:ring-2 focus-visible:ring-primary/60',
        className
      )}
      {...props}
    />
  );
}

export function TabsContent({ className, ...props }) {
  return (
    <TabsPrimitive.Content
      className={cn('flex-1 overflow-hidden min-h-0 flex flex-col', className)}
      {...props}
    />
  );
}

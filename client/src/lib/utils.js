import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

/**
 * Combines clsx (conditional classes) + tailwind-merge (deduplication).
 * Usage: cn('base', condition && 'extra', className)
 */
export function cn(...inputs) {
  return twMerge(clsx(inputs));
}

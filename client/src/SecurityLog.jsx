import { useEffect, useRef } from 'react';
import { Download } from 'lucide-react';
import { ScrollArea } from './components/ui/ScrollArea';
import { Button } from './components/ui/Button';
import { Badge } from './components/ui/Badge';
import { cn } from './lib/utils';

const DOT = {
  info:    'bg-primary',
  success: 'bg-success',
  error:   'bg-danger',
  warn:    'bg-warning',
};

export default function SecurityLog({ logs, onClear }) {
  const bottomRef = useRef(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const handleExport = () => {
    const lines = logs.map((e) => `[${e.time}] [${e.level.toUpperCase()}] ${e.text}`);
    const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security-log-${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 px-4 h-11 border-b border-border bg-card shrink-0">
        <span className="text-xs font-bold uppercase tracking-widest text-muted">
          Security Log
        </span>
        <div className="flex items-center gap-1.5">
          <Badge variant="muted">{logs.length}</Badge>
          <Button
            variant="ghost"
            size="sm"
            onClick={handleExport}
            disabled={logs.length === 0}
            aria-label="Export security log as text file"
          >
            <Download size={12} />
            Export
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={onClear}
            aria-label="Clear security log"
          >
            Clear
          </Button>
        </div>
      </div>

      {/* One scroll area for the log */}
      <ScrollArea className="flex-1 min-h-0">
        <ul
          aria-live="polite"
          aria-label="Security event log"
          className="flex flex-col divide-y divide-border/40"
        >
          {logs.map((e, i) => (
            <li
              key={e.id}
              className={cn(
                'flex items-start gap-2.5 px-4 py-2 text-xs leading-snug font-code',
                i % 2 === 0 ? 'bg-background' : 'bg-card'
              )}
            >
              <span className="text-[10px] text-subtle shrink-0 mt-0.5">
                {e.time}
              </span>
              <span
                className={cn('w-1.5 h-1.5 rounded-full mt-1.5 shrink-0', DOT[e.level] ?? 'bg-muted')}
                aria-hidden="true"
              />
              <span
                className={cn(
                  'break-words flex-1',
                  e.level === 'error' ? 'text-danger/90' : e.level === 'warn' ? 'text-warning/90' : 'text-foreground/85'
                )}
              >
                {e.text}
              </span>
            </li>
          ))}
          <li ref={bottomRef} aria-hidden="true" />
        </ul>
      </ScrollArea>
    </div>
  );
}

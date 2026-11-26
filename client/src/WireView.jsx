import { useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { ScrollArea } from './components/ui/ScrollArea';
import { Badge } from './components/ui/Badge';
import { cn } from './lib/utils';

/**
 * Tokenize formatted JSON into safe React <span> elements (no dangerouslySetInnerHTML).
 * React escapes all text nodes automatically.
 */
function renderColouredJson(obj) {
  const json = JSON.stringify(obj, null, 2);
  const tokenRe = /("(?:\\.|[^"\\])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;
  const nodes = [];
  let lastIndex = 0;
  let match;
  let idx = 0;

  while ((match = tokenRe.exec(json)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(json.slice(lastIndex, match.index));
    }
    const token = match[0];
    let cls = 'text-warning';
    if (/^"/.test(token)) {
      cls = /:$/.test(token) ? 'text-primary/80' : 'text-success/80';
    } else if (/true|false|null/.test(token)) {
      cls = 'text-warning/80';
    }
    nodes.push(
      <span key={idx++} className={cls}>
        {token}
      </span>
    );
    lastIndex = tokenRe.lastIndex;
  }

  if (lastIndex < json.length) {
    nodes.push(json.slice(lastIndex));
  }
  return nodes;
}

function WireFrame({ frame }) {
  const [open, setOpen] = useState(true);
  const isOut = frame.direction === 'OUT';

  return (
    <div className="rounded-lg border border-border overflow-hidden">
      <button
        type="button"
        className="w-full flex items-center justify-between px-3 py-1.5 bg-card hover:bg-card-hover transition-colors text-left gap-2"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
      >
        <span className={cn('font-code text-[10px] font-bold', isOut ? 'text-primary' : 'text-success')}>
          {isOut ? 'CLIENT → SERVER' : 'SERVER → CLIENT'}
        </span>
        <div className="flex items-center gap-2">
          <span className="font-code text-[10px] text-subtle">{frame.time}</span>
          {open ? <ChevronDown size={12} className="text-muted" /> : <ChevronRight size={12} className="text-muted" />}
        </div>
      </button>
      {open && (
        <pre className="font-code text-[11px] leading-relaxed px-3 py-2 text-muted whitespace-pre-wrap break-all">
          {renderColouredJson(frame.payload)}
        </pre>
      )}
    </div>
  );
}

export default function WireView({ wireFrames }) {
  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 px-4 h-11 border-b border-border bg-card shrink-0">
        <span className="text-xs font-bold uppercase tracking-widest text-muted">Wire View</span>
        <Badge variant="muted">{wireFrames.length} frames</Badge>
      </div>

      <ScrollArea className="flex-1 min-h-0">
        <div className="p-4 pb-6 flex flex-col gap-2">
          {/* Eavesdrop note */}
          <div className="rounded-lg border border-warning/25 bg-warning/8 px-3 py-2 text-[11px] text-warning/90 leading-snug">
            <strong>Passive Eavesdropper View.</strong> Attacker sees every frame below in
            plaintext. HMAC gives <strong>integrity + authenticity</strong>, not
            confidentiality — sniffers can read messages but cannot forge, modify, or derive
            the session key from DH public values alone.
          </div>

          {wireFrames.length === 0 && (
            <p className="text-xs text-muted text-center py-4">
              No frames yet — start a session to capture traffic.
            </p>
          )}

          {wireFrames.map((f) => <WireFrame key={f.id} frame={f} />)}
        </div>
      </ScrollArea>
    </div>
  );
}

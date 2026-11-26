import { useEffect, useRef } from 'react';
import { motion, AnimatePresence, useReducedMotion } from 'framer-motion';
import { ShieldCheck, ShieldX, ShieldAlert, Lock, Shield, Play, Square } from 'lucide-react';
import { Badge } from './components/ui/Badge';
import { Skeleton } from './components/ui/Skeleton';
import { ScrollArea } from './components/ui/ScrollArea';
import { Input } from './components/ui/Input';
import { Button } from './components/ui/Button';
import { Tooltip } from './components/ui/Tooltip';
import { cn } from './lib/utils';

/* ── Chat bubble ─────────────────────────────────────────────── */
function Bubble({ msg }) {
  const prefersReduced = useReducedMotion();
  const isAttack = msg.sender === 'attack';
  const isMine   = msg.sender === 'mine';
  const isServer = msg.sender === 'server';
  const verified = msg.status === 'Verified';

  return (
    <motion.div
      className={cn(
        'flex flex-col max-w-[80%]',
        isMine   && 'self-end items-end',
        isServer && 'self-start items-start',
        isAttack && 'self-end items-end'
      )}
      initial={prefersReduced ? false : { opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
    >
      {/* Sender label */}
      <div className="flex items-center gap-1.5 mb-1 px-1">
        {isAttack  && <ShieldAlert size={12} className="text-danger" />}
        {isMine    && <Lock size={12} className="text-muted" />}
        {isServer  && <Shield size={12} className="text-muted" />}
        <span className="text-[11px] font-bold uppercase tracking-wider text-muted">
          {isAttack  ? `${msg.attackLabel} (blocked)` : isMine ? 'You (C2S)' : 'Server (S2C)'}
        </span>
      </div>

      {/* Bubble */}
      <div
        className={cn(
          'rounded-xl px-3.5 py-2.5 text-sm text-foreground break-words',
          isMine   && 'bg-primary/15 border border-primary/30',
          isServer && 'bg-card border border-border',
          isAttack && 'bg-danger/8 border-l-2 border-l-danger border border-danger/25'
        )}
      >
        <p className="leading-snug">{msg.text}</p>

        {/* Meta row */}
        <div className="flex items-center gap-3 mt-2 font-code text-[10px] text-muted">
          <span>#{msg.counter}</span>
          <span className="truncate max-w-[100px]">
            {msg.tag ? `${msg.tag.slice(0, 12)}…` : '—'}
          </span>
          <Badge
            variant={verified ? 'success' : 'danger'}
            className="text-[9px] py-0 leading-tight"
          >
            {verified
              ? <><ShieldCheck size={9} />Verified</>
              : <><ShieldX     size={9} />Rejected</>}
          </Badge>
        </div>

        {msg.reason && (
          <p className="mt-1.5 text-[11px] text-danger/80">{msg.reason}</p>
        )}
      </div>
    </motion.div>
  );
}

/* ── "Server verifying…" skeleton ───────────────────────────── */
function VerifyingSkeleton() {
  return (
    <motion.div
      className="self-start flex flex-col max-w-[60%]"
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0 }}
    >
      <span className="text-[11px] text-muted uppercase font-bold tracking-wider mb-1 px-1 flex items-center gap-1.5">
        <Shield size={11} />
        Server verifying…
      </span>
      <div className="bg-card border border-border rounded-xl px-3.5 py-2.5 flex flex-col gap-2">
        <Skeleton className="h-3 w-40" />
        <Skeleton className="h-2 w-24" />
      </div>
    </motion.div>
  );
}

/* ── Empty state ─────────────────────────────────────────────── */
function EmptyState({ isDone }) {
  return (
    <div className="m-auto flex flex-col items-center gap-5 max-w-xs text-center p-6">
      <div className="w-14 h-14 rounded-full bg-primary/10 border border-primary/20 flex items-center justify-center">
        <ShieldCheck size={28} className="text-primary" />
      </div>
      <div>
        <h3 className="font-bold text-foreground mb-3 text-sm">Secure Chat Lab</h3>
        <ol className="text-left space-y-2.5">
          {[
            { n: 1, text: isDone ? 'Key exchange complete ✓' : 'DH key exchange in progress…', done: isDone },
            { n: 2, text: 'Type a message below and press Enter' },
            { n: 3, text: 'Use the Attack Simulator to test HMAC defences' },
          ].map(({ n, text, done }) => (
            <li key={n} className="flex items-start gap-2.5">
              <span className={cn(
                'flex-shrink-0 w-5 h-5 rounded-full border text-[11px] font-bold flex items-center justify-center',
                done ? 'border-success/50 text-success bg-success/10' : 'border-border text-primary bg-primary/5'
              )}>
                {n}
              </span>
              <span className={cn('text-xs leading-snug mt-0.5', done ? 'text-success' : 'text-muted')}>{text}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

/* ── ChatPanel ───────────────────────────────────────────────── */
export default function ChatPanel({
  messages, isDone, isConnected, draft, setDraft,
  onSend, waitingReply, nextC2SCounter,
  demoRunning, demoProgress, onStartDemo, onStopDemo,
}) {
  const bottomRef = useRef(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, waitingReply]);

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 px-4 h-11 border-b border-border bg-card shrink-0">
        <span className="text-xs font-bold uppercase tracking-widest text-muted">
          Secure Session
        </span>
        <div className="flex items-center gap-2">
          <span className="font-code text-[11px] text-subtle" title="Next C2S counter">
            C2S #{nextC2SCounter}
          </span>
          {demoRunning ? (
            <Button
              variant="destructive"
              size="sm"
              onClick={onStopDemo}
              aria-label="Stop automated demo mode"
            >
              <Square size={11} />
              Stop Demo
            </Button>
          ) : (
            <Tooltip tip="Auto-run: 3 messages → Tamper → Replay → Forgery → Reflection → Final message" side="bottom">
              <Button
                variant="outline"
                size="sm"
                disabled={!isDone || !isConnected}
                onClick={onStartDemo}
                aria-label="Run automated demo mode"
              >
                <Play size={11} />
                Demo Mode
              </Button>
            </Tooltip>
          )}
        </div>
      </div>

      {/* Demo progress indicator */}
      {demoRunning && demoProgress && (
        <div className="px-4 py-2 border-b border-border bg-primary/10 text-xs text-primary font-semibold flex items-center justify-between gap-2 shrink-0">
          <span>Demo Mode ({demoProgress.step}/{demoProgress.total}): {demoProgress.label}</span>
          <span className="font-code text-[11px]">
            {Math.round((demoProgress.step / demoProgress.total) * 100)}%
          </span>
        </div>
      )}

      {/* Messages scroll — ONLY scroll area in this panel */}
      <ScrollArea className="flex-1 min-h-0">
        <div
          className="flex flex-col gap-3 p-4"
          role="log"
          aria-label="Chat messages"
          aria-live="polite"
        >
          {messages.length === 0 ? (
            <EmptyState isDone={isDone} />
          ) : (
            <AnimatePresence initial={false}>
              {messages.map((m) => <Bubble key={m.id} msg={m} />)}
            </AnimatePresence>
          )}

          <AnimatePresence>
            {waitingReply && <VerifyingSkeleton key="verify-skeleton" />}
          </AnimatePresence>

          <div ref={bottomRef} aria-hidden="true" />
        </div>
      </ScrollArea>

      {/* Composer */}
      <form
        className="flex gap-2 p-4 border-t border-border bg-card shrink-0"
        onSubmit={onSend}
        aria-label="Send message"
      >
        <Input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder={isDone ? 'Type a message and press Enter…' : 'Waiting for key exchange…'}
          disabled={!isDone || !isConnected}
          aria-label="Message text"
          autoComplete="off"
        />
        <Button
          type="submit"
          size="md"
          disabled={!isDone || !isConnected || !draft.trim()}
          aria-label="Send message"
        >
          Send
        </Button>
      </form>
    </div>
  );
}

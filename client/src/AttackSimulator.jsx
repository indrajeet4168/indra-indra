import { motion, AnimatePresence, useReducedMotion } from 'framer-motion';
import { Pencil, Repeat, KeyRound, FlipHorizontal, Eye, ShieldCheck, ShieldAlert } from 'lucide-react';
import { Button } from './components/ui/Button';
import { Badge } from './components/ui/Badge';
import { Spinner } from './components/ui/Spinner';
import { ScrollArea } from './components/ui/ScrollArea';
import { Tooltip } from './components/ui/Tooltip';
import { cn } from './lib/utils';

/**
 * Attack Simulator Panel — Phase 3
 *
 * Attack 1 (Tamper): Changes the message text, keeps the original HMAC tag.
 *   HMAC covers `${direction}|${counter}|${message}`, so any text change fails verification.
 *
 * Attack 2 (Replay): Resends a valid, previously accepted packet verbatim.
 *   The HMAC tag is still valid — but counter ≤ lastAcceptedCounter, so it's rejected.
 *
 * Attack 3 (Forgery): Sends a random 64-hex tag without knowing the session key.
 *   P(success) = 1/2^256 — effectively impossible.
 *
 * Attack 4 (Reflection): Bounces a valid S2C reply back to the server as C2S.
 *   The direction string "S2C" vs "C2S" is baked into HMAC; the server verifies as C2S → fails.
 *
 * Attack 5 (Eavesdrop): Passive — sends nothing, opens Wire View.
 */

const ATTACKS = [
  {
    id: 'tamper',
    num: '01',
    Icon: Pencil,
    name: 'Tamper Attack',
    desc: 'Alters the plaintext while keeping the original counter and HMAC tag. HMAC-SHA256 binds the message text; any change invalidates the tag.',
    tip: 'Shows that HMAC detects modification — even changing one character fails verification.',
    label: 'Launch Tamper',
    requiresSent: true,
  },
  {
    id: 'replay',
    num: '02',
    Icon: Repeat,
    name: 'Replay Attack',
    desc: 'Resends an exact copy of a previously accepted packet (valid tag, same counter). The monotonic counter check rejects it.',
    tip: 'Shows that HMAC alone is not enough — the counter stops re-use of old valid packets.',
    label: 'Launch Replay',
    requiresSent: true,
  },
  {
    id: 'forgery',
    num: '03',
    Icon: KeyRound,
    name: 'Forgery Attack',
    desc: 'Crafts a fake message with a random 64-hex tag. Without the 256-bit session key the probability of a valid HMAC is 1 in 2²⁵⁶.',
    tip: 'Shows that HMAC is unforgeable without the shared secret derived from Diffie-Hellman.',
    label: 'Launch Forgery',
    requiresSent: false,
  },
  {
    id: 'reflection',
    num: '04',
    Icon: FlipHorizontal,
    name: 'Reflection Attack',
    desc: 'Bounces a valid server reply ("S2C") back as if from the client ("C2S"). The direction string is inside the HMAC so it fails.',
    tip: 'Shows why the HMAC input includes "C2S"/"S2C" — stops an attacker replaying server messages back.',
    label: 'Launch Reflection',
    requiresServer: true,
  },
];

function AnimatedCount({ value, colorClass }) {
  const prefersReduced = useReducedMotion();
  return (
    <span className={cn('text-3xl font-black tabular-nums leading-none', colorClass)}>
      <AnimatePresence mode="wait">
        <motion.span
          key={value}
          initial={prefersReduced ? false : { opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={prefersReduced ? false : { opacity: 0, y: 6 }}
          transition={{ duration: 0.14 }}
          className="inline-block"
        >
          {value}
        </motion.span>
      </AnimatePresence>
    </span>
  );
}

function ResultArea({ result }) {
  const prefersReduced = useReducedMotion();
  if (!result) return null;

  return (
    <AnimatePresence mode="wait">
      <motion.div
        key={result.status}
        initial={prefersReduced ? false : { opacity: 0, height: 0 }}
        animate={{ opacity: 1, height: 'auto' }}
        exit={{ opacity: 0, height: 0 }}
        transition={{ duration: 0.2 }}
        className="overflow-hidden"
      >
        <div className={cn(
          'mt-2 flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold',
          result.status === 'pending'   && 'bg-warning/8  border border-warning/25 text-warning/90',
          result.status === 'blocked'   && 'bg-success/8  border border-success/25 text-success',
          result.status === 'succeeded' && 'bg-danger/8   border border-danger/25  text-danger',
        )}>
          {result.status === 'pending'   && <><Spinner size={12} />Waiting for server response…</>}
          {result.status === 'blocked'   && <><ShieldCheck size={12} />BLOCKED: {result.reason}</>}
          {result.status === 'succeeded' && <><ShieldAlert size={12} />ATTACK SUCCEEDED — server accepted invalid packet!</>}
        </div>
      </motion.div>
    </AnimatePresence>
  );
}

export default function AttackSimulator({
  isReady, lastSentPacket, lastServerPacket,
  scoreboard, attackResults, onLaunchAttack, onOpenWire,
}) {
  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 px-4 h-11 border-b border-border bg-card shrink-0">
        <span className="text-xs font-bold uppercase tracking-widest text-muted">Attack Simulator</span>
        <Badge variant={isReady ? 'success' : 'muted'}>
          {isReady ? 'Live' : 'Standby'}
        </Badge>
      </div>

      {/* Scoreboard — 3 stat tiles */}
      <div className="grid grid-cols-3 divide-x divide-border border-b border-border bg-card shrink-0">
        {[
          { label: 'Launched', value: scoreboard.launched, color: 'text-foreground' },
          { label: 'Blocked',  value: scoreboard.blocked,  color: 'text-success' },
          { label: 'Succeeded',value: scoreboard.succeeded,color: 'text-danger' },
        ].map(({ label, value, color }) => (
          <div key={label} className="flex flex-col items-center py-3 bg-card">
            <AnimatedCount value={value} colorClass={color} />
            <span className="text-[10px] font-bold uppercase tracking-widest text-muted mt-1">
              {label}
            </span>
          </div>
        ))}
      </div>

      {/* Attack cards — single scroll area */}
      <ScrollArea className="flex-1 min-h-0">
        <div
          className="flex flex-col gap-3 p-4 pb-6"
          role="list"
          aria-label="Attack options"
        >
          {ATTACKS.map((atk) => {
            const { Icon } = atk;
            const missingSent   = atk.requiresSent   && !lastSentPacket;
            const missingServer = atk.requiresServer && !lastServerPacket;
            const disabled = !isReady || missingSent || missingServer;
            const hint = !isReady
              ? 'Complete key exchange first'
              : (missingSent || missingServer)
                ? 'Send a message first'
                : null;

            return (
              <div
                key={atk.id}
                className="rounded-xl border border-border bg-card overflow-hidden"
                role="listitem"
              >
                <div className="px-4 pt-3 pb-2">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="font-code text-[10px] text-subtle">{atk.num}</span>
                    <Icon size={13} className="text-muted" />
                    <span className="text-sm font-bold text-foreground">{atk.name}</span>
                  </div>
                  <p className="text-xs text-muted leading-snug">{atk.desc}</p>
                </div>
                <div className="px-4 pb-3">
                  <Tooltip tip={atk.tip} side="left">
                    <Button
                      variant="destructive-outline"
                      size="md"
                      className="w-full"
                      disabled={disabled}
                      onClick={() => onLaunchAttack(atk.id)}
                      aria-label={atk.label}
                    >
                      <Icon size={13} />
                      {atk.label}
                    </Button>
                  </Tooltip>
                  {hint && (
                    <p className="mt-1.5 text-[11px] text-warning/80 flex items-center gap-1">
                      {hint}
                    </p>
                  )}
                  <ResultArea result={attackResults[atk.id]} />
                </div>
              </div>
            );
          })}

          {/* Passive eavesdrop card */}
          <div className="rounded-xl border border-border bg-card overflow-hidden" role="listitem">
            <div className="px-4 pt-3 pb-2">
              <div className="flex items-center gap-2 mb-1">
                <span className="font-code text-[10px] text-subtle">05</span>
                <Eye size={13} className="text-muted" />
                <span className="text-sm font-bold text-foreground">Eavesdrop (Passive)</span>
              </div>
              <p className="text-xs text-muted leading-snug">
                Sniffs all raw JSON frames without sending anything. Reveals plaintext messages and
                DH public values, but cannot forge tags or recover the session key.
              </p>
            </div>
            <div className="px-4 pb-3">
              <Tooltip tip="HMAC provides integrity and authenticity — not confidentiality. Anyone on the wire can read messages; they just can't modify or forge them." side="left">
                <Button
                  variant="outline"
                  size="md"
                  className="w-full"
                  disabled={!isReady}
                  onClick={onOpenWire}
                  aria-label="Open Wire View"
                >
                  <Eye size={13} />
                  Open Wire View
                </Button>
              </Tooltip>
              <p className="mt-1.5 text-[11px] text-subtle">
                Passive — sends nothing. Inspect raw frames in Wire View →
              </p>
            </div>
          </div>
        </div>
      </ScrollArea>
    </div>
  );
}

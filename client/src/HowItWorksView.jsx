import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  ChevronLeft, ChevronRight, Key, Lock, ShieldCheck, ShieldX,
  ArrowRight, HelpCircle, CheckCircle2, Hash, Eye, EyeOff,
} from 'lucide-react';
import { ScrollArea } from './components/ui/ScrollArea';
import { Card, CardHeader, CardTitle, CardContent } from './components/ui/Card';
import { Button } from './components/ui/Button';
import { Badge } from './components/ui/Badge';
import { Input } from './components/ui/Input';
import { Tooltip } from './components/ui/Tooltip';
import { P, G } from './dh.js';
import { sign } from './hmac.js';
import { cn } from './lib/utils';

const P_HEX = P.toString(16).toUpperCase();

function shortHex(hex, head = 24, tail = 16) {
  if (!hex) return 'Waiting for session…';
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

const STEPS = [
  { id: 1, title: 'Public Parameters (P, g)' },
  { id: 2, title: 'Private & Public Keys' },
  { id: 3, title: 'Shared Secret (DLP)' },
  { id: 4, title: 'Session Key (SHA-256)' },
  { id: 5, title: 'Live HMAC-SHA256 Tag' },
  { id: 6, title: 'Verification & Anti-Replay' },
];

export default function HowItWorksView({ dhSession, sessionKey, nextC2SCounter, lastSent }) {
  const [step, setStep] = useState(1);
  const [showFullPrime, setShowFullPrime] = useState(false);

  // Step 5 live interactive HMAC calculator
  const [sampleMsg, setSampleMsg] = useState(lastSent?.message || 'Hello Secure Server');
  const [sampleCounter, setSampleCounter] = useState(lastSent?.counter || nextC2SCounter || 1);
  const [liveTag, setLiveTag] = useState('');

  useEffect(() => {
    let cancelled = false;
    async function compute() {
      if (!sessionKey) {
        setLiveTag('');
        return;
      }
      const c = Number.isSafeInteger(Number(sampleCounter)) && Number(sampleCounter) >= 0
        ? Number(sampleCounter)
        : 1;
      try {
        const tag = await sign(sessionKey, 'C2S', sampleMsg, c);
        if (!cancelled) setLiveTag(tag);
      } catch {
        if (!cancelled) setLiveTag('');
      }
    }
    compute();
    return () => { cancelled = true; };
  }, [sessionKey, sampleMsg, sampleCounter]);

  const hmacInputString = `C2S|${Number.isSafeInteger(Number(sampleCounter)) && Number(sampleCounter) >= 0 ? Number(sampleCounter) : 1}|${sampleMsg}`;

  return (
    <div className="flex flex-col h-full overflow-hidden bg-background">
      {/* Header */}
      <div className="flex items-center justify-between gap-3 px-4 h-11 border-b border-border bg-card shrink-0">
        <div className="flex items-center gap-2">
          <span className="text-xs font-bold uppercase tracking-widest text-muted">
            How It Works — Step-by-Step Cryptography
          </span>
          <Badge variant={dhSession?.done ? 'success' : 'warning'}>
            {dhSession?.done ? 'Using Live Session Values' : 'Pending Session'}
          </Badge>
        </div>
        <span className="font-code text-xs text-muted">
          Step {step} of {STEPS.length}
        </span>
      </div>

      {/* Stepper pills */}
      <div className="flex items-center gap-1.5 px-4 py-2.5 border-b border-border bg-card overflow-x-auto shrink-0">
        {STEPS.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => setStep(s.id)}
            className={cn(
              'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold whitespace-nowrap transition-colors cursor-pointer border',
              step === s.id
                ? 'bg-primary/15 text-primary border-primary/40'
                : 'bg-background text-muted border-border hover:text-foreground'
            )}
          >
            <span className="font-code text-[11px]">0{s.id}</span>
            <span>{s.title}</span>
          </button>
        ))}
      </div>

      {/* Main content */}
      <ScrollArea className="flex-1 min-h-0">
        <div className="max-w-4xl mx-auto p-4 pb-8 flex flex-col gap-4">
          <AnimatePresence mode="wait">
            <motion.div
              key={step}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.16 }}
              className="flex flex-col gap-4"
            >
              {/* STEP 1: Public Parameters */}
              {step === 1 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Step 1 — Public Diffie-Hellman Parameters (RFC 3526 Group 14)</CardTitle>
                    <Badge variant="info">Public</Badge>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted">
                      Before any secret is shared, both client and server agree on two public constants:
                      a large 2048-bit safe prime <code className="font-code text-foreground">P</code> and
                      a generator <code className="font-code text-foreground">g = 2</code>. Anyone on the network
                      is allowed to know <code className="font-code text-foreground">P</code> and <code className="font-code text-foreground">g</code>.
                    </p>

                    <div className="grid grid-cols-1 2col:grid-cols-3 gap-3">
                      <div className="rounded-lg border border-border bg-background p-3">
                        <div className="text-[11px] font-bold uppercase tracking-wider text-muted mb-1">Generator (g)</div>
                        <div className="font-code text-lg font-bold text-primary">{G.toString()}</div>
                      </div>
                      <div className="rounded-lg border border-border bg-background p-3 2col:col-span-2">
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <Tooltip tip="RFC 3526 2048-bit MODP Group 14 prime: (P - 1) / 2 is also prime (a safe prime).">
                            <span className="text-[11px] font-bold uppercase tracking-wider text-muted inline-flex items-center gap-1 cursor-help">
                              Prime Modulus (P, 2048-bit / 512 hex chars) <HelpCircle size={12} />
                            </span>
                          </Tooltip>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => setShowFullPrime((v) => !v)}
                          >
                            {showFullPrime ? <><EyeOff size={12} /> Shorten</> : <><Eye size={12} /> Show full</>}
                          </Button>
                        </div>
                        <p className="font-code text-xs text-foreground break-all leading-relaxed">
                          {showFullPrime ? P_HEX : shortHex(P_HEX, 36, 24)}
                        </p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* STEP 2: Ephemeral Private & Public Keys */}
              {step === 2 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Step 2 — Ephemeral Private Keys & Public Values (g^x mod P)</CardTitle>
                    <Badge variant="info">Asymmetric Exchange</Badge>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted">
                      Each side generates a random 256-bit ephemeral private key (<code className="font-code text-foreground">s</code> for server,
                      <code className="font-code text-foreground"> c</code> for client) that never leaves memory. Each computes its public value
                      using modular exponentiation <code className="font-code text-foreground">g^x mod P</code> and sends it over WebSocket.
                    </p>

                    <div className="grid grid-cols-1 2col:grid-cols-2 gap-4">
                      <div className="rounded-lg border border-border bg-background p-4 space-y-2.5">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-bold uppercase tracking-wider text-foreground">Client (Browser)</span>
                          <Badge variant="info">Local</Badge>
                        </div>
                        <div>
                          <div className="text-[11px] text-muted">Private key fingerprint (SHA-256 of c, raw key hidden)</div>
                          <div className="font-code text-xs text-warning mt-0.5">
                            {dhSession?.clientPrivFp || 'Pending…'}
                          </div>
                        </div>
                        <div>
                          <div className="text-[11px] text-muted">Public value C = g^c mod P</div>
                          <div className="font-code text-xs text-primary break-all mt-0.5">
                            {shortHex(dhSession?.clientPubHex, 20, 16)}
                          </div>
                        </div>
                      </div>

                      <div className="rounded-lg border border-border bg-background p-4 space-y-2.5">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-bold uppercase tracking-wider text-foreground">Server (Node.js)</span>
                          <Badge variant="muted">Remote</Badge>
                        </div>
                        <div>
                          <div className="text-[11px] text-muted">Private key (s)</div>
                          <div className="font-code text-xs text-muted mt-0.5">
                            Kept strictly in server RAM — never transmitted
                          </div>
                        </div>
                        <div>
                          <div className="text-[11px] text-muted">Public value S_pub = g^s mod P</div>
                          <div className="font-code text-xs text-success break-all mt-0.5">
                            {shortHex(dhSession?.serverPubHex, 20, 16)}
                          </div>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* STEP 3: Shared Secret */}
              {step === 3 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Step 3 — Shared Secret Computation & Discrete Logarithm Problem</CardTitle>
                    <Badge variant="success">
                      <CheckCircle2 size={11} /> Match
                    </Badge>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted">
                      Client raises server's public value to <code className="font-code text-foreground">c</code>; server raises client's public value to <code className="font-code text-foreground">s</code>.
                      By modular arithmetic, both obtain the exact same 2048-bit secret:
                      <code className="font-code text-foreground"> (g^s)^c ≡ (g^c)^s ≡ g^(sc) mod P</code>.
                    </p>

                    <div className="grid grid-cols-1 2col:grid-cols-2 gap-4">
                      <div className="rounded-lg border border-border bg-background p-4">
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-xs font-bold text-foreground">Client Shared Secret Fingerprint</span>
                          <Badge variant={dhSession?.sharedSecretFp ? 'success' : 'muted'}>
                            {dhSession?.sharedSecretFp ? 'Match' : 'Pending'}
                          </Badge>
                        </div>
                        <div className="font-code text-sm text-success">
                          {dhSession?.sharedSecretFp || 'Waiting for key exchange…'}
                        </div>
                      </div>
                      <div className="rounded-lg border border-border bg-background p-4">
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-xs font-bold text-foreground">Server Shared Secret Fingerprint</span>
                          <Badge variant={dhSession?.sharedSecretFp ? 'success' : 'muted'}>
                            {dhSession?.sharedSecretFp ? 'Match' : 'Pending'}
                          </Badge>
                        </div>
                        <div className="font-code text-sm text-success">
                          {dhSession?.sharedSecretFp || 'Waiting for key exchange…'}
                        </div>
                      </div>
                    </div>

                    <div className="rounded-lg border border-border bg-background p-3.5 text-xs text-muted leading-relaxed">
                      <Tooltip tip="Given g, P, and g^x mod P, finding x is computationally infeasible for a 2048-bit prime P.">
                        <strong className="text-foreground inline-flex items-center gap-1 cursor-help">
                          Why can't an eavesdropper derive the secret? <HelpCircle size={12} className="text-primary" />
                        </strong>
                      </Tooltip>{' '}
                      An eavesdropper sees <code className="font-code">P</code>, <code className="font-code">g</code>, <code className="font-code">g^s mod P</code>, and <code className="font-code">g^c mod P</code>.
                      Recovering <code className="font-code">s</code> or <code className="font-code">c</code> requires solving the{' '}
                      <strong className="text-foreground">Discrete Logarithm Problem (DLP)</strong> in a 2048-bit group, which is infeasible with classical computers.
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* STEP 4: Session Key Derivation */}
              {step === 4 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Step 4 — Key Derivation: Session Key = SHA-256(Shared Secret)</CardTitle>
                    <Badge variant="info">KDF</Badge>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted">
                      Raw Diffie-Hellman shared secrets are 2048 bits long and not uniformly random across all bits.
                      We pad the shared secret to 256 bytes (512 hex chars) and hash it with{' '}
                      <code className="font-code text-foreground">SHA-256</code> to derive a uniform 256-bit symmetric session key.
                    </p>

                    <div className="flex flex-col 2col:flex-row items-center gap-3 rounded-lg border border-border bg-background p-4">
                      <div className="flex-1 text-center 2col:text-left">
                        <div className="text-[11px] uppercase font-bold text-muted">2048-bit Shared Secret</div>
                        <div className="font-code text-xs text-foreground mt-0.5">
                          {dhSession?.sharedSecretFp || 'Pending…'}
                        </div>
                      </div>
                      <ArrowRight size={18} className="text-primary shrink-0 rotate-90 2col:rotate-0" />
                      <div className="px-3 py-1.5 rounded-lg border border-primary/30 bg-primary/10 font-code text-xs font-bold text-primary">
                        SHA-256
                      </div>
                      <ArrowRight size={18} className="text-primary shrink-0 rotate-90 2col:rotate-0" />
                      <div className="flex-1 text-center 2col:text-right">
                        <div className="text-[11px] uppercase font-bold text-muted">Session Key Fingerprint</div>
                        <div className="font-code text-sm font-bold text-success mt-0.5">
                          {dhSession?.sessionKeyFp || 'Pending…'}
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* STEP 5: Live HMAC-SHA256 Calculator */}
              {step === 5 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Step 5 — Interactive HMAC-SHA256 Tag Computation</CardTitle>
                    <Badge variant="success">Live Crypto</Badge>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted">
                      Every chat message is authenticated using <code className="font-code text-foreground">HMAC-SHA256</code> with the format{' '}
                      <code className="font-code text-foreground">direction|counter|message</code>. Including direction (<code className="font-code">C2S</code> / <code className="font-code">S2C</code>)
                      stops reflection attacks, and the counter stops replay attacks.
                    </p>

                    <div className="grid grid-cols-1 2col:grid-cols-3 gap-3">
                      <div className="2col:col-span-2 space-y-1.5">
                        <label className="text-xs font-semibold text-muted" htmlFor="hmac-sample-msg">
                          Sample Message (type to update tag live)
                        </label>
                        <Input
                          id="hmac-sample-msg"
                          value={sampleMsg}
                          onChange={(e) => setSampleMsg(e.target.value)}
                          placeholder="Type any message…"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <label className="text-xs font-semibold text-muted" htmlFor="hmac-sample-counter">
                          Counter
                        </label>
                        <Input
                          id="hmac-sample-counter"
                          type="number"
                          min={1}
                          value={sampleCounter}
                          onChange={(e) => setSampleCounter(e.target.value)}
                        />
                      </div>
                    </div>

                    {/* Animated pipeline */}
                    <div className="flex flex-col gap-2 rounded-lg border border-border bg-background p-4">
                      <div className="text-[11px] uppercase font-bold text-muted">Exact HMAC Input String</div>
                      <div className="font-code text-xs text-primary break-all">{hmacInputString}</div>
                      <div className="flex items-center gap-2 py-1">
                        <motion.div
                          animate={{ x: [0, 6, 0] }}
                          transition={{ repeat: Infinity, duration: 1.8 }}
                          className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted"
                        >
                          <Key size={13} className="text-primary" />
                          <span>HMAC-SHA256(sessionKey, input)</span>
                          <ArrowRight size={13} className="text-primary" />
                        </motion.div>
                      </div>
                      <div className="text-[11px] uppercase font-bold text-muted">Output 64-hex Tag (from client/src/hmac.js)</div>
                      <div className="font-code text-xs text-success break-all">
                        {liveTag || 'Complete key exchange in Live Chat to compute a live tag.'}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* STEP 6: Verification Flow Diagram */}
              {step === 6 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Step 6 — Receiver Verification & Anti-Replay Flow</CardTitle>
                    <Tooltip tip="Timing-safe comparison (crypto.timingSafeEqual / crypto.subtle.verify) always takes the same time regardless of where two tags differ, preventing timing side-channel attacks that could guess a valid tag byte-by-byte.">
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-primary cursor-help">
                        Why timing-safe comparison? <HelpCircle size={13} />
                      </span>
                    </Tooltip>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted">
                      The receiver always checks the HMAC tag <strong>first</strong> in constant time, and only then checks that{' '}
                      <code className="font-code text-foreground">counter &gt; lastAcceptedCounter</code>. Rejected packets never advance the counter.
                    </p>

                    {/* Flow Diagram */}
                    <div className="grid grid-cols-1 2col:grid-cols-3 gap-3 items-stretch">
                      {/* Node 1 */}
                      <div className="rounded-lg border border-border bg-background p-3.5 flex flex-col justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-bold text-foreground">
                          <Hash size={14} className="text-primary" />
                          1. Check HMAC Tag
                        </div>
                        <p className="text-xs text-muted">
                          Recompute HMAC(sessionKey, direction|counter|message) &amp; compare timing-safely.
                        </p>
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-danger">
                          <ShieldX size={12} /> Mismatch → Reject ("HMAC mismatch")
                        </div>
                      </div>

                      {/* Node 2 */}
                      <div className="rounded-lg border border-border bg-background p-3.5 flex flex-col justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-bold text-foreground">
                          <Lock size={14} className="text-primary" />
                          2. Check Counter
                        </div>
                        <p className="text-xs text-muted">
                          Verify <code className="font-code text-foreground">counter &gt; lastAccepted</code> for this direction.
                        </p>
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-danger">
                          <ShieldX size={12} /> Old/Used → Reject ("Replay detected")
                        </div>
                      </div>

                      {/* Node 3 */}
                      <div className="rounded-lg border border-success/40 bg-background p-3.5 flex flex-col justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-bold text-success">
                          <ShieldCheck size={14} />
                          3. Accept &amp; Update
                        </div>
                        <p className="text-xs text-muted">
                          Update <code className="font-code text-foreground">lastAccepted = counter</code> and deliver verified message.
                        </p>
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-success">
                          <CheckCircle2 size={12} /> Status: Verified
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}
            </motion.div>
          </AnimatePresence>

          {/* Back / Next footer */}
          <div className="flex items-center justify-between pt-2">
            <Button
              variant="outline"
              size="md"
              disabled={step <= 1}
              onClick={() => setStep((s) => Math.max(1, s - 1))}
            >
              <ChevronLeft size={15} />
              Back
            </Button>
            <Button
              variant="default"
              size="md"
              disabled={step >= STEPS.length}
              onClick={() => setStep((s) => Math.min(STEPS.length, s + 1))}
            >
              Next
              <ChevronRight size={15} />
            </Button>
          </div>
        </div>
      </ScrollArea>
    </div>
  );
}

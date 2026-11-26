import { useState, useEffect, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Play, StepForward, RotateCcw, User, Skull, ShieldCheck,
  ShieldAlert, ArrowRight, HelpCircle, Lock,
} from 'lucide-react';
import { ScrollArea } from './components/ui/ScrollArea';
import { Card, CardHeader, CardTitle, CardContent } from './components/ui/Card';
import { Button } from './components/ui/Button';
import { Badge } from './components/ui/Badge';
import { Tooltip } from './components/ui/Tooltip';
import { runMitmSimulation } from './lib/mitm.js';
import { cn } from './lib/utils';

export default function MitmDemoView() {
  const [protectedMode, setProtectedMode] = useState(false);
  const [sim, setSim] = useState(null);
  const [visibleCount, setVisibleCount] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [runningSim, setRunningSim] = useState(false);

  const prepareSimulation = useCallback(async (prot) => {
    setRunningSim(true);
    setIsPlaying(false);
    const res = await runMitmSimulation({
      protectedMode: prot,
      message: 'Transfer $100 to Bob',
    });
    setSim(res);
    setVisibleCount(0);
    setRunningSim(false);
    return res;
  }, []);

  useEffect(() => {
    prepareSimulation(protectedMode);
  }, [protectedMode, prepareSimulation]);

  // Auto-play timer when "Run" is clicked
  useEffect(() => {
    if (!isPlaying || !sim) return;
    if (visibleCount >= sim.steps.length) {
      setIsPlaying(false);
      return;
    }
    const timer = setTimeout(() => {
      setVisibleCount((c) => Math.min(sim.steps.length, c + 1));
    }, 850);
    return () => clearTimeout(timer);
  }, [isPlaying, visibleCount, sim]);

  const handleRun = async () => {
    if (!sim) return;
    if (visibleCount >= sim.steps.length) {
      setVisibleCount(0);
    }
    setIsPlaying(true);
  };

  const handleStep = () => {
    if (!sim) return;
    setIsPlaying(false);
    setVisibleCount((c) => Math.min(sim.steps.length, c + 1));
  };

  const handleReset = () => {
    prepareSimulation(protectedMode);
  };

  const currentStep = sim && visibleCount > 0 ? sim.steps[visibleCount - 1] : null;
  const finished = sim && visibleCount >= sim.steps.length;

  return (
    <div className="flex flex-col h-full overflow-hidden bg-background">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 px-4 h-11 border-b border-border bg-card shrink-0">
        <span className="text-xs font-bold uppercase tracking-widest text-muted">
          Man-in-the-Middle (MITM) Attack Demo
        </span>
        <Badge variant={finished ? (sim?.aborted ? 'success' : 'danger') : 'info'}>
          {finished ? sim.status : 'Interactive Simulation'}
        </Badge>
      </div>

      <ScrollArea className="flex-1 min-h-0">
        <div className="max-w-5xl mx-auto p-4 pb-8 flex flex-col gap-4">
          {/* Controls bar */}
          <Card>
            <CardContent className="p-4 flex flex-col 2col:flex-row items-start 2col:items-center justify-between gap-4">
              <label className="flex items-center gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={protectedMode}
                  onChange={(e) => setProtectedMode(e.target.checked)}
                  className="w-4 h-4 accent-primary cursor-pointer"
                />
                <span className="text-xs font-semibold text-foreground">
                  Authenticate the DH public values with a pre-shared secret HMAC
                </span>
                <Tooltip tip="When enabled, Alice signs her DH public value with a pre-shared key (PSK) unknown to Mallory. Bob detects Mallory's substituted key and aborts.">
                  <HelpCircle size={13} className="text-muted cursor-help shrink-0" />
                </Tooltip>
              </label>

              <div className="flex items-center gap-2 shrink-0">
                <Button variant="default" size="sm" onClick={handleRun} disabled={runningSim || isPlaying}>
                  <Play size={13} />
                  Run
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleStep}
                  disabled={runningSim || !sim || visibleCount >= sim.steps.length}
                >
                  <StepForward size={13} />
                  Step ({visibleCount}/{sim?.steps.length ?? 0})
                </Button>
                <Button variant="ghost" size="sm" onClick={handleReset} disabled={runningSim}>
                  <RotateCcw size={13} />
                  Reset
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* 3 Actors Stage */}
          <div className="grid grid-cols-1 2col:grid-cols-3 gap-4">
            {/* Alice */}
            <Card className={cn(currentStep?.from === 'Alice' || currentStep?.to === 'Alice' ? 'border-primary' : '')}>
              <CardHeader>
                <CardTitle className="flex items-center gap-1.5">
                  <User size={14} className="text-primary" /> Alice (Client)
                </CardTitle>
                <Badge variant="info">Honest</Badge>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <div>
                  <span className="text-muted">Public Key A:</span>
                  <div className="font-code text-foreground break-all">{sim?.publicValues.alicePub || '—'}</div>
                </div>
                <div>
                  <span className="text-muted">Session Key Fingerprint:</span>
                  <div className={cn('font-code font-bold', finished && !sim?.aborted ? 'text-warning' : 'text-muted')}>
                    {finished ? sim?.fingerprints.alice : 'Pending…'}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Mallory */}
            <Card className={cn(currentStep ? 'border-danger/60' : '')}>
              <CardHeader>
                <CardTitle className="flex items-center gap-1.5 text-danger">
                  <Skull size={14} /> Mallory (Attacker)
                </CardTitle>
                <Badge variant={finished && sim?.aborted ? 'success' : 'danger'}>
                  {finished && sim?.aborted ? 'Blocked' : 'Active MITM'}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <div>
                  <span className="text-muted">Key with Alice (K_AM):</span>
                  <div className="font-code font-bold text-danger">
                    {finished ? sim?.fingerprints.malloryAlice : 'Pending…'}
                  </div>
                </div>
                <div>
                  <span className="text-muted">Key with Bob (K_MB):</span>
                  <div className="font-code font-bold text-danger">
                    {finished ? sim?.fingerprints.malloryBob : 'Pending…'}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Bob */}
            <Card className={cn(currentStep?.from === 'Bob' || currentStep?.to === 'Bob' ? 'border-primary' : '')}>
              <CardHeader>
                <CardTitle className="flex items-center gap-1.5">
                  <User size={14} className="text-success" /> Bob (Server)
                </CardTitle>
                <Badge variant="success">Honest</Badge>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <div>
                  <span className="text-muted">Public Key B:</span>
                  <div className="font-code text-foreground break-all">{sim?.publicValues.bobPub || '—'}</div>
                </div>
                <div>
                  <span className="text-muted">Session Key Fingerprint:</span>
                  <div className={cn('font-code font-bold', finished && !sim?.aborted ? 'text-warning' : 'text-muted')}>
                    {finished ? sim?.fingerprints.bob : 'Pending…'}
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Animated Step-by-Step Message Flow */}
          <Card>
            <CardHeader>
              <CardTitle>Step-by-Step Message Flow</CardTitle>
              <span className="font-code text-xs text-muted">
                {visibleCount} / {sim?.steps.length ?? 0} steps
              </span>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {visibleCount === 0 && (
                <p className="text-xs text-muted text-center py-4">
                  Click <strong>Run</strong> or <strong>Step</strong> to watch the Diffie-Hellman exchange unfold.
                </p>
              )}

              <AnimatePresence initial={false}>
                {sim?.steps.slice(0, visibleCount).map((s) => (
                  <motion.div
                    key={s.id}
                    initial={{ opacity: 0, x: -12 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ duration: 0.2 }}
                    className={cn(
                      'rounded-lg border p-3 text-xs space-y-1 bg-background',
                      s.status === 'blocked' ? 'border-success/50' :
                      s.status === 'compromised' || s.status === 'tampered' ? 'border-danger/40' :
                      'border-border'
                    )}
                  >
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div className="flex items-center gap-2 font-bold text-foreground">
                        <span className="font-code text-[11px] text-muted">0{s.id}</span>
                        <span>{s.from}</span>
                        <ArrowRight size={12} className="text-primary" />
                        <span>{s.to}</span>
                        <span className="text-muted font-normal">— {s.title}</span>
                      </div>
                      <Badge
                        variant={
                          s.status === 'blocked' ? 'success' :
                          s.status === 'compromised' || s.status === 'tampered' ? 'danger' : 'warning'
                        }
                      >
                        {s.status}
                      </Badge>
                    </div>
                    <p className="text-muted">{s.detail}</p>
                    <div className="font-code text-[11px] text-primary break-all">{s.payload}</div>
                  </motion.div>
                ))}
              </AnimatePresence>

              {/* Final verdict banner */}
              {finished && sim && (
                <motion.div
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  className={cn(
                    'rounded-lg border p-3.5 flex items-start gap-2.5 text-xs',
                    sim.aborted
                      ? 'border-success/40 bg-success/10 text-success'
                      : 'border-danger/40 bg-danger/10 text-danger'
                  )}
                >
                  {sim.aborted ? <ShieldCheck size={16} className="shrink-0 mt-0.5" /> : <ShieldAlert size={16} className="shrink-0 mt-0.5" />}
                  <div className="space-y-1">
                    <div className="font-bold">
                      {sim.aborted ? 'KEY EXCHANGE ABORTED — MITM BLOCKED' : 'SESSION COMPROMISED — SILENT MITM SUCCEEDED'}
                    </div>
                    <p className="text-foreground/85">{sim.reason}</p>
                  </div>
                </motion.div>
              )}
            </CardContent>
          </Card>

          {/* Note on real-world solution */}
          <div className="rounded-xl border border-border bg-card px-4 py-3 flex items-center gap-2.5 text-xs text-muted">
            <Lock size={14} className="text-primary shrink-0" />
            <span>
              <strong className="text-foreground">Real-world solution:</strong> In real systems this is solved with digital signatures/certificates (RSA, Practical 4/7).
            </span>
          </div>
        </div>
      </ScrollArea>
    </div>
  );
}

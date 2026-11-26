import { useEffect, useRef, useState, useCallback } from 'react';
import { Toaster, toast } from 'sonner';
import { motion, AnimatePresence } from 'framer-motion';
import { Shield, Wifi, Key, RefreshCw, Copy, Check, Info, AlertTriangle } from 'lucide-react';

import { TooltipProvider, Tooltip } from './components/ui/Tooltip';
import { Tabs, TabsList, TabsTrigger, TabsContent } from './components/ui/Tabs';
import { Button } from './components/ui/Button';
import { Badge } from './components/ui/Badge';
import { Separator } from './components/ui/Separator';
import { Dialog, DialogTrigger, DialogContent } from './components/ui/Dialog';

import ChatPanel      from './ChatPanel.jsx';
import AttackSimulator from './AttackSimulator.jsx';
import SecurityLog    from './SecurityLog.jsx';
import WireView       from './WireView.jsx';
import HowItWorksView from './HowItWorksView.jsx';
import SecurityConceptsView from './SecurityConceptsView.jsx';
import MitmDemoView   from './MitmDemoView.jsx';

import {
  generatePrivate, computePublic, computeShared, deriveSessionKey, getKeyFingerprint,
} from './dh.js';
import { sign, verify } from './hmac.js';
import { cn } from './lib/utils';

const WS_URL = 'ws://localhost:5000';

function ts() {
  return new Date().toLocaleTimeString([], {
    hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function randomHexTag() {
  const b = new Uint8Array(32);
  window.crypto.getRandomValues(b);
  return Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
}

async function hexFingerprint(hexStr) {
  const bytes = new TextEncoder().encode(hexStr);
  const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash).subarray(0, 8))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(':');
}

/* ── Status Pill ─────────────────────────────────────────────── */
function StatusPill({ icon: Icon, label, variant, tip, glow }) {
  const colorMap = {
    success: 'text-success border-success/30 bg-success/8',
    pending: 'text-warning border-warning/30 bg-warning/8',
    danger:  'text-danger  border-danger/30  bg-danger/8',
    muted:   'text-muted   border-border     bg-card',
  };
  return (
    <Tooltip tip={tip} side="bottom">
      <div
        className={cn(
          'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold',
          colorMap[variant] ?? colorMap.muted,
          glow && 'pill-glow'
        )}
        role="status"
        aria-label={tip}
      >
        {Icon && <Icon size={12} />}
        {label}
      </div>
    </Tooltip>
  );
}

/* ── Fingerprint pill with copy button ───────────────────────── */
function FingerprintPill({ fingerprint }) {
  const [copied, setCopied] = useState(false);

  const copy = () => {
    navigator.clipboard.writeText(fingerprint).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  if (!fingerprint) return null;

  return (
    <Tooltip tip="SHA-256 session key fingerprint — compare with server console to confirm matching keys" side="bottom">
      <div className="inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/8 px-3 py-1 max-w-[220px]">
        <Key size={11} className="text-primary shrink-0" />
        <span className="font-code text-[11px] text-primary truncate">{fingerprint}</span>
        <Tooltip tip={copied ? 'Copied!' : 'Copy fingerprint'} side="top">
          <button
            type="button"
            onClick={copy}
            aria-label="Copy session key fingerprint"
            className="ml-0.5 text-primary/60 hover:text-primary transition-colors shrink-0"
          >
            <AnimatePresence mode="wait">
              {copied
                ? <motion.span key="check" initial={{ scale: 0.6 }} animate={{ scale: 1 }} exit={{ scale: 0.6 }}>
                    <Check size={11} />
                  </motion.span>
                : <motion.span key="copy" initial={{ scale: 0.6 }} animate={{ scale: 1 }} exit={{ scale: 0.6 }}>
                    <Copy size={11} />
                  </motion.span>}
            </AnimatePresence>
          </button>
        </Tooltip>
      </div>
    </Tooltip>
  );
}

/* ═══════════════════════════════════════════════════════════════
   App — orchestrates all state + WebSocket + crypto
   ═══════════════════════════════════════════════════════════════ */
export default function App() {
  /* Connection / key exchange */
  const [connStatus, setConnStatus] = useState('Connecting…');
  const [keyXStatus, setKeyXStatus] = useState('pending');
  const [fingerprint, setFingerprint] = useState(null);

  /* Chat */
  const [messages,     setMessages]     = useState([]);
  const [draft,        setDraft]        = useState('');
  const [waitingReply, setWaitingReply] = useState(false);

  /* Security log */
  const [secLogs, setSecLogs] = useState([]);

  /* Attack simulator */
  const [lastSent,    setLastSent]    = useState(null);
  const [lastServer,  setLastServer]  = useState(null);
  const [scoreboard,  setScoreboard]  = useState({ launched: 0, blocked: 0, succeeded: 0 });
  const [atkResults,  setAtkResults]  = useState({});
  const [wireFrames,  setWireFrames]  = useState([]);

  /* Layout */
  const [activeView, setActiveView] = useState('chat'); // 'chat' | 'how' | 'concepts' | 'mitm'
  const [dhSession, setDhSession]   = useState(null);
  const [logTab,    setLogTab]      = useState('log');   // 'log' | 'wire'
  const [rightTab,  setRightTab]    = useState('log');   // for 2-col
  const [mobileTab, setMobileTab]   = useState('chat');  // for single-col

  /* Reconnect & Demo mode */
  const [reconnectN, setReconnectN]     = useState(0);
  const [demoRunning, setDemoRunning]   = useState(false);
  const [demoProgress, setDemoProgress] = useState(null);

  /* Refs — ephemeral crypto & counters, never persisted */
  const wsRef             = useRef(null);
  const sessionKeyRef     = useRef(null);
  const keyDoneRef        = useRef(false);
  const c2sCounterRef     = useRef(1);
  const lastS2CRef        = useRef(0);
  const pendingAttacksRef = useRef([]);
  const lastSentRef       = useRef(null);
  const lastServerRef     = useRef(null);
  const demoCancelRef     = useRef(false);
  const reconnectTimerRef = useRef(null);
  const [nextC2S, setNextC2S] = useState(1); // mirror for display only

  /* ── Helpers ──────────────────────────────────────────────── */
  const addLog = useCallback((level, text) => {
    setSecLogs((p) => [...p, { id: `${Date.now()}-${Math.random()}`, time: ts(), level, text }]);
  }, []);

  const recordWire = useCallback((direction, payload) => {
    setWireFrames((p) => [
      ...p,
      { id: `${Date.now()}-${Math.random()}`, time: ts(), direction, payload },
    ]);
  }, []);

  /**
   * sendRaw(obj) — sends ANY JSON over the WebSocket and captures it in Wire View.
   * Exposed so attack buttons can call it directly without touching real counters.
   */
  const sendRaw = useCallback((obj) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      addLog('warn', 'Cannot send: socket not open.');
      return false;
    }
    recordWire('OUT', obj);
    ws.send(JSON.stringify(obj));
    return true;
  }, [addLog, recordWire]);

  /* ── WebSocket lifecycle ──────────────────────────────────── */
  useEffect(() => {
    let gone = false;

    // Reset everything on new connection
    if (reconnectTimerRef.current) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
    demoCancelRef.current     = true;
    setDemoRunning(false);
    setDemoProgress(null);

    sessionKeyRef.current     = null;
    keyDoneRef.current        = false;
    c2sCounterRef.current     = 1;
    lastS2CRef.current        = 0;
    pendingAttacksRef.current = [];
    lastSentRef.current       = null;
    lastServerRef.current     = null;

    setConnStatus('Connecting…');
    setKeyXStatus('pending');
    setFingerprint(null);
    setDhSession(null);
    setMessages([]);
    setWaitingReply(false);
    setLastSent(null);
    setLastServer(null);
    setScoreboard({ launched: 0, blocked: 0, succeeded: 0 });
    setAtkResults({});
    setWireFrames([]);
    setNextC2S(1);
    setSecLogs([{ id: 'init', time: ts(), level: 'info', text: `Connecting to ${WS_URL}…` }]);

    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen = () => {
      if (gone) return;
      setConnStatus('Connected');
      addLog('info', 'WebSocket open. Awaiting DH public key from server…');
    };

    ws.onmessage = async (ev) => {
      if (gone) return;
      let pkt;
      try { pkt = JSON.parse(ev.data); } catch {
        addLog('error', 'Received malformed packet (invalid JSON).');
        return;
      }
      recordWire('IN', pkt);

      /* ── Diffie-Hellman init ───────────────────────────────── */
      if (pkt.type === 'dh-init') {
        try {
          const serverPub  = BigInt('0x' + pkt.publicKey);
          const clientPriv = generatePrivate();
          const clientPub  = computePublic(clientPriv);
          sendRaw({ type: 'dh-reply', publicKey: clientPub.toString(16) });
          const shared  = computeShared(clientPriv, serverPub);
          const key     = await deriveSessionKey(shared);
          const fp      = await getKeyFingerprint(key);
          const [clientPrivFp, sharedSecretFp] = await Promise.all([
            hexFingerprint(clientPriv.toString(16)),
            hexFingerprint(shared.toString(16)),
          ]);
          if (gone) return;
          sessionKeyRef.current = key;
          setFingerprint(fp);
          setDhSession({
            done: false,
            serverPubHex: pkt.publicKey,
            clientPubHex: clientPub.toString(16),
            clientPrivFp,
            sharedSecretFp,
            sessionKeyFp: fp,
            sessionKey: key,
          });
          addLog('info', `Session key derived. Fingerprint: ${fp}`);
        } catch (e) {
          addLog('error', `DH failed: ${e.message}`);
          setConnStatus('Error');
          ws.close();
        }
        return;
      }

      /* ── DH ack ──────────────────────────────────────────────── */
      if (pkt.type === 'dh-ack') {
        keyDoneRef.current = true;
        setKeyXStatus('done');
        setDhSession((prev) => (prev ? { ...prev, done: true } : prev));
        addLog('success', 'Key exchange complete. HMAC-SHA256 secure channel active.');
        return;
      }

      /* ── S2C chat message ─────────────────────────────────── */
      if (pkt.type === 'chat') {
        // If an attack was pending and server somehow ACCEPTED it → note SUCCEEDED
        if (pendingAttacksRef.current.length > 0) {
          const pa = pendingAttacksRef.current.shift();
          setWaitingReply(false);
          setScoreboard((p) => ({ ...p, succeeded: p.succeeded + 1 }));
          setAtkResults((p) => ({ ...p, [pa.attackId]: { status: 'succeeded' } }));
          addLog('error', `WARNING: ${pa.attackLabel} unexpectedly accepted by server!`);
          toast.error(`${pa.attackLabel}: SUCCEEDED — server accepted invalid packet`);
          return;
        }

        setWaitingReply(false);
        const { counter, message, tag } = pkt;

        if (!keyDoneRef.current || !sessionKeyRef.current) {
          sendRaw({ type: 'reject', reason: 'Key exchange not completed', counter: counter ?? 0 });
          return;
        }
        if (typeof message !== 'string' || !Number.isSafeInteger(counter) || counter < 1 || typeof tag !== 'string') {
          sendRaw({ type: 'reject', reason: 'Malformed message', counter: counter ?? 0 });
          return;
        }

        const tagOk = await verify(sessionKeyRef.current, 'S2C', message, counter, tag);
        if (gone) return;

        if (!tagOk) {
          const reason = 'HMAC mismatch (message tampered)';
          addLog('error', `S2C rejected (#${counter}): ${reason}`);
          sendRaw({ type: 'reject', reason, counter });
          setMessages((p) => [...p, { id: uid(), sender: 'server', counter, text: message, tag, status: 'Rejected', reason }]);
          return;
        }
        if (counter <= lastS2CRef.current) {
          const reason = 'Replay detected (counter already used or too old)';
          addLog('error', `S2C rejected (#${counter}): ${reason}`);
          sendRaw({ type: 'reject', reason, counter });
          setMessages((p) => [...p, { id: uid(), sender: 'server', counter, text: message, tag, status: 'Rejected', reason }]);
          return;
        }

        lastS2CRef.current = counter;
        const srvPkt = { type: 'chat', counter, message, tag };
        lastServerRef.current = srvPkt;
        setLastServer(srvPkt);
        addLog('success', `S2C verified (#${counter}).`);
        setMessages((p) => [...p, { id: uid(), sender: 'server', counter, text: message, tag, status: 'Verified' }]);
        return;
      }

      /* ── Server rejected a packet ─────────────────────────── */
      if (pkt.type === 'reject') {
        const pa = pendingAttacksRef.current.shift();
        if (pa) {
          setScoreboard((prev) => ({ ...prev, blocked: prev.blocked + 1 }));
          setAtkResults((prev) => ({ ...prev, [pa.attackId]: { status: 'blocked', reason: pkt.reason } }));
          addLog('error', `${pa.attackLabel} blocked (#${pkt.counter}): ${pkt.reason}`);
          toast.success(`${pa.attackLabel}: BLOCKED`, {
            description: pkt.reason,
            duration: 3000,
          });
          setMessages((prev) => [...prev, {
            id: uid(), sender: 'attack',
            attackLabel: pa.attackLabel,
            counter: pkt.counter,
            text: pa.attackedMessage,
            tag: pa.attackedTag,
            status: 'Rejected',
            reason: pkt.reason,
          }]);
        } else {
          setWaitingReply(false);
          addLog('error', `Server rejected message (#${pkt.counter}): ${pkt.reason}`);
          setMessages((prev) => prev.map((m) =>
            m.sender === 'mine' && m.counter === pkt.counter
              ? { ...m, status: 'Rejected', reason: pkt.reason }
              : m
          ));
        }
      }
    };

    ws.onerror = () => {
      if (gone) return;
      setConnStatus('Error');
      addLog('error', 'WebSocket connection error.');
    };

    ws.onclose = () => {
      if (gone) return;
      setConnStatus('Reconnecting…');
      setKeyXStatus('pending');
      setWaitingReply(false);
      keyDoneRef.current = false;
      demoCancelRef.current = true;
      setDemoRunning(false);
      addLog('warn', 'WebSocket closed — reconnecting in 3s…');
      toast.warning('Server connection lost — reconnecting…');
      reconnectTimerRef.current = setTimeout(() => {
        if (!gone) setReconnectN((n) => n + 1);
      }, 3000);
    };

    return () => {
      gone = true;
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      ws.close();
    };
  }, [reconnectN]); // eslint-disable-line react-hooks/exhaustive-deps

  /* ── Send normal chat message ─────────────────────────────── */
  const sendChatText = useCallback(async (rawText) => {
    const text = rawText.trim();
    if (!text || !keyDoneRef.current || !sessionKeyRef.current) return false;

    const counter = c2sCounterRef.current++;
    setNextC2S(c2sCounterRef.current);
    const tag = await sign(sessionKeyRef.current, 'C2S', text, counter);
    const pkt = { type: 'chat', counter, message: text, tag };

    if (!sendRaw(pkt)) return false;

    setWaitingReply(true);
    lastSentRef.current = pkt;
    setLastSent(pkt);
    addLog('info', `Sent C2S #${counter} tag=${tag.slice(0, 12)}…`);
    setMessages((p) => [...p, { id: uid(), sender: 'mine', counter, text, tag, status: 'Verified' }]);
    return true;
  }, [addLog, sendRaw]);

  const handleSend = useCallback(async (e) => {
    e.preventDefault();
    const ok = await sendChatText(draft);
    if (ok) setDraft('');
  }, [draft, sendChatText]);

  /* ── Launch attack ────────────────────────────────────────── */
  const handleLaunchAttack = useCallback((attackId) => {
    if (!keyDoneRef.current || !wsRef.current || wsRef.current.readyState !== WebSocket.OPEN) return;

    const latestSent = lastSentRef.current;
    const latestServer = lastServerRef.current;

    let pkt = null;
    let attackLabel = '';

    if (attackId === 'tamper' && latestSent) {
      attackLabel = 'Tamper Attack';
      // Change the text but keep the original tag — HMAC will catch it
      pkt = { type: 'chat', counter: latestSent.counter, message: `${latestSent.message} [HACKED]`, tag: latestSent.tag };
    } else if (attackId === 'replay' && latestSent) {
      attackLabel = 'Replay Attack';
      // Send the exact same packet again — counter check catches it
      pkt = { ...latestSent };
    } else if (attackId === 'forgery') {
      attackLabel = 'Forgery Attack';
      // Random tag with no knowledge of the session key
      // NOTE: c2sCounterRef.current is READ-ONLY here — we do NOT advance the counter
      pkt = { type: 'chat', counter: c2sCounterRef.current, message: 'Forged: grant admin', tag: randomHexTag() };
    } else if (attackId === 'reflection' && latestServer) {
      attackLabel = 'Reflection Attack';
      // The server's reply was tagged "S2C"; we send it as "C2S" — direction mismatch
      pkt = { type: 'chat', counter: latestServer.counter, message: latestServer.message, tag: latestServer.tag };
    }

    if (!pkt) return;

    pendingAttacksRef.current.push({
      attackId,
      attackLabel,
      attackedMessage: pkt.message,
      attackedTag: pkt.tag,
    });
    setScoreboard((p) => ({ ...p, launched: p.launched + 1 }));
    setAtkResults((p) => ({ ...p, [attackId]: { status: 'pending' } }));
    addLog('warn', `Launched ${attackLabel} (counter=${pkt.counter})…`);
    sendRaw(pkt);
  }, [addLog, sendRaw]);

  /* ── Automated Demo Mode ─────────────────────────────────── */
  const handleStopDemo = useCallback(() => {
    demoCancelRef.current = true;
    setDemoRunning(false);
    setDemoProgress(null);
  }, []);

  const handleStartDemo = useCallback(async () => {
    if (!keyDoneRef.current || demoRunning) return;
    demoCancelRef.current = false;
    setDemoRunning(true);

    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    const steps = [
      { label: 'Sending message 1/3', run: () => sendChatText('Hello server! Starting DH + HMAC demo.') },
      { label: 'Sending message 2/3', run: () => sendChatText('Every message carries a fresh counter.') },
      { label: 'Sending message 3/3', run: () => sendChatText('Session integrity is active.') },
      { label: 'Launching Tamper Attack',     run: () => handleLaunchAttack('tamper') },
      { label: 'Launching Replay Attack',     run: () => handleLaunchAttack('replay') },
      { label: 'Launching Forgery Attack',    run: () => handleLaunchAttack('forgery') },
      { label: 'Launching Reflection Attack', run: () => handleLaunchAttack('reflection') },
      { label: 'Sending final normal message', run: () => sendChatText('Normal message after all attacks — still accepted!') },
    ];

    for (let i = 0; i < steps.length; i++) {
      if (demoCancelRef.current || !keyDoneRef.current) break;
      setDemoProgress({ step: i + 1, total: steps.length, label: steps[i].label });
      await steps[i].run();
      await wait(1200);
    }

    setDemoRunning(false);
    setDemoProgress(null);
  }, [demoRunning, sendChatText, handleLaunchAttack]);

  /* ── Computed status ─────────────────────────────────────────── */
  const isConnected = connStatus === 'Connected';
  const isDone      = keyXStatus === 'done';
  const connVariant = isConnected ? 'success' : connStatus === 'Error' ? 'danger' : 'pending';
  const keyVariant  = isDone ? 'success' : 'pending';

  /* ── Shared panel components (avoid duplication) ─────────── */
  const chatPanel   = <ChatPanel messages={messages} isDone={isDone} isConnected={isConnected}
                        draft={draft} setDraft={setDraft} onSend={handleSend}
                        waitingReply={waitingReply} nextC2SCounter={nextC2S}
                        demoRunning={demoRunning} demoProgress={demoProgress}
                        onStartDemo={handleStartDemo} onStopDemo={handleStopDemo} />;
  const attackPanel = <AttackSimulator isReady={isDone && isConnected}
                        lastSentPacket={lastSent} lastServerPacket={lastServer}
                        scoreboard={scoreboard} attackResults={atkResults}
                        onLaunchAttack={handleLaunchAttack}
                        onOpenWire={() => { setLogTab('wire'); setRightTab('wire'); setMobileTab('wire'); }} />;
  const logPanel    = <SecurityLog logs={secLogs} onClear={() => setSecLogs([])} />;
  const wirePanel   = <WireView wireFrames={wireFrames} />;

  /* ── Log/Wire tabs (right col on 3-col, right tab on 2-col) ─ */
  const logWireTabs = (defaultTab = logTab) => (
    <Tabs
      value={logTab}
      onValueChange={setLogTab}
      className="flex flex-col h-full overflow-hidden"
    >
      <TabsList>
        <TabsTrigger value="log">Security Log</TabsTrigger>
        <TabsTrigger value="wire">Wire View ({wireFrames.length})</TabsTrigger>
      </TabsList>
      <TabsContent value="log">{logPanel}</TabsContent>
      <TabsContent value="wire">{wirePanel}</TabsContent>
    </Tabs>
  );

  /* ── 2-col: right side has Attacks + Log + Wire ─────────── */
  const twoColRight = (
    <Tabs
      value={rightTab}
      onValueChange={setRightTab}
      className="flex flex-col h-full overflow-hidden"
    >
      <TabsList>
        <TabsTrigger value="attacks">Attacks</TabsTrigger>
        <TabsTrigger value="log">Log</TabsTrigger>
        <TabsTrigger value="wire">Wire</TabsTrigger>
      </TabsList>
      <TabsContent value="attacks">{attackPanel}</TabsContent>
      <TabsContent value="log">{logPanel}</TabsContent>
      <TabsContent value="wire">{wirePanel}</TabsContent>
    </Tabs>
  );

  /* ── Single-col mobile: bottom tab bar ───────────────────── */
  const mobileLayout = (
    <div className="flex flex-col h-full overflow-hidden">
      <div className="flex-1 overflow-hidden min-h-0">
        <AnimatePresence mode="wait">
          {mobileTab === 'chat'    && <motion.div key="chat"    className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>{chatPanel}</motion.div>}
          {mobileTab === 'attacks' && <motion.div key="attacks" className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>{attackPanel}</motion.div>}
          {mobileTab === 'log'     && <motion.div key="log"     className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>{logPanel}</motion.div>}
          {mobileTab === 'wire'    && <motion.div key="wire"    className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>{wirePanel}</motion.div>}
        </AnimatePresence>
      </div>
      {/* Bottom tab bar */}
      <div className="flex border-t border-border bg-card shrink-0" role="tablist" aria-label="Navigation">
        {[
          { v: 'chat',    label: 'Chat' },
          { v: 'attacks', label: 'Attacks' },
          { v: 'log',     label: 'Log' },
          { v: 'wire',    label: 'Wire' },
        ].map(({ v, label }) => (
          <button
            key={v}
            role="tab"
            type="button"
            aria-selected={mobileTab === v}
            className={cn(
              'flex-1 py-2.5 text-xs font-semibold uppercase tracking-wider transition-colors',
              mobileTab === v ? 'text-primary border-t-2 border-primary -mt-px' : 'text-muted'
            )}
            onClick={() => setMobileTab(v)}
          >
            {label}
          </button>
        ))}
      </div>
    </div>
  );

  return (
    <TooltipProvider>
      <div className="flex flex-col h-full overflow-hidden bg-background text-foreground font-sans">

        {/* ═══ TOP BAR ════════════════════════════════════════ */}
        <header
          className="flex flex-wrap items-center justify-between gap-2.5 px-4 py-2 min-h-[56px] border-b border-border bg-card shrink-0"
          role="banner"
        >
          {/* Brand */}
          <div className="flex items-center gap-2.5 shrink-0">
            <Shield size={20} className="text-success" aria-hidden="true" />
            <div className="leading-tight">
              <div className="text-sm font-bold text-foreground">Secure Chat Lab</div>
              <div className="text-[11px] text-muted hidden 2col:block">RFC 3526 DH · HMAC-SHA256 · Anti-Replay</div>
            </div>
          </div>

          {/* Top-level View Navigation (segmented control) */}
          <nav
            aria-label="Primary views"
            role="tablist"
            className="flex items-center gap-1 rounded-lg border border-border bg-background p-1 overflow-x-auto max-w-full"
          >
            {[
              { id: 'chat',     label: 'Live Chat' },
              { id: 'how',      label: 'How It Works' },
              { id: 'concepts', label: 'Security Concepts' },
              { id: 'mitm',     label: 'MITM Demo' },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={activeView === item.id}
                onClick={() => setActiveView(item.id)}
                className={cn(
                  'px-2.5 py-1 rounded-md text-xs font-semibold whitespace-nowrap transition-colors cursor-pointer',
                  activeView === item.id
                    ? 'bg-primary text-white'
                    : 'text-muted hover:text-foreground'
                )}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {/* Right: status pills + fingerprint + reconnect */}
          <div className="flex items-center gap-2 flex-wrap justify-end min-w-0">
            <StatusPill
              icon={Wifi}
              label={connStatus}
              variant={connVariant}
              tip={isConnected ? 'WebSocket connection is open and healthy' : `Connection status: ${connStatus}`}
              glow={isConnected}
            />
            <StatusPill
              icon={Key}
              label={`Key exchange: ${keyXStatus}`}
              variant={keyVariant}
              tip={isDone
                ? 'Diffie-Hellman key exchange complete — session key established'
                : 'DH key exchange in progress. Wait for the server to send its public value.'}
            />
            <FingerprintPill fingerprint={fingerprint} />
            <Tooltip tip="Start a new Diffie-Hellman session and clear the chat" side="bottom">
              <Button
                variant="outline"
                size="sm"
                onClick={() => setReconnectN((n) => n + 1)}
                aria-label="Reconnect and start a new session"
              >
                <RefreshCw size={13} />
                Reconnect
              </Button>
            </Tooltip>
            <Dialog>
              <Tooltip tip="About this project & Course Outcome mapping" side="bottom">
                <DialogTrigger asChild>
                  <Button variant="ghost" size="icon" aria-label="About Secure Chat Lab">
                    <Info size={15} />
                  </Button>
                </DialogTrigger>
              </Tooltip>
              <DialogContent
                title="Secure Chat Lab — DH + HMAC-SHA256"
                description="College Cryptography Project: Practical 5 (Diffie-Hellman) + Practical 8 (HMAC-SHA256)"
              >
                <div className="space-y-3 text-xs text-muted">
                  <div className="rounded-lg border border-border bg-background p-3 space-y-1.5">
                    <div className="font-bold text-foreground">Course Outcomes (CO) Mapping</div>
                    <p><strong className="text-foreground">CO1:</strong> Threat modelling, CIA triad, and live Attack Simulator (Tamper, Replay, Forgery, Reflection, Eavesdrop, MITM).</p>
                    <p><strong className="text-foreground">CO2:</strong> Manual 2048-bit RFC 3526 Diffie-Hellman key exchange using BigInt <code className="font-code">modPow</code> + SHA-256 key derivation.</p>
                    <p><strong className="text-foreground">CO3:</strong> Per-message HMAC-SHA256 authentication with timing-safe comparison and per-direction anti-replay counters.</p>
                  </div>
                  <div className="rounded-lg border border-border bg-background p-3 space-y-1">
                    <div className="font-bold text-foreground">How to Run</div>
                    <pre className="font-code text-[11px] text-primary whitespace-pre-wrap">
npm install{'\n'}npm run dev   # Server :5000 + Client :5173{'\n'}npm test      # Run automated test suite
                    </pre>
                  </div>
                </div>
              </DialogContent>
            </Dialog>
          </div>
        </header>

        {/* Disconnected / Reconnecting banner */}
        {!isConnected && (
          <div
            role="alert"
            className="flex items-center justify-between gap-2 px-4 py-1.5 border-b border-warning/30 bg-warning/10 text-xs text-warning shrink-0"
          >
            <span className="flex items-center gap-2 font-semibold">
              <AlertTriangle size={13} />
              {connStatus === 'Reconnecting…'
                ? 'Server connection lost — reconnecting automatically…'
                : `Connection status: ${connStatus}`}
            </span>
            <span className="text-[11px] text-warning/80">Send &amp; attacks disabled until reconnected</span>
          </div>
        )}

        {/* ═══ WORKSPACE ══════════════════════════════════════ */}
        <div className="flex flex-1 overflow-hidden min-h-0">
          {activeView === 'chat' && (
            <>
              {/* ── MOBILE: single column + bottom tab bar (< 2col breakpoint) */}
              <div className="flex 2col:hidden w-full overflow-hidden">
                {mobileLayout}
              </div>

              {/* ── 2-COL: Chat | right tabs (2col to 3col) */}
              <div className="hidden 2col:flex 3col:hidden w-full overflow-hidden">
                <div className="flex flex-col flex-[1.2] min-w-0 border-r border-border overflow-hidden">
                  {chatPanel}
                </div>
                <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
                  {twoColRight}
                </div>
              </div>

              {/* ── 3-COL: Chat | Attacks | Log/Wire (≥ 3col breakpoint) */}
              <div className="hidden 3col:flex w-full overflow-hidden">
                <div className="flex flex-col overflow-hidden border-r border-border" style={{ flex: '1.2', minWidth: 0 }}>
                  {chatPanel}
                </div>
                <div className="flex flex-col overflow-hidden border-r border-border" style={{ flex: '1', minWidth: 0 }}>
                  {attackPanel}
                </div>
                <div className="flex flex-col overflow-hidden" style={{ flex: '1', minWidth: 0 }}>
                  {logWireTabs()}
                </div>
              </div>
            </>
          )}

          {activeView === 'how' && (
            <div className="w-full h-full overflow-hidden">
              <HowItWorksView
                dhSession={dhSession}
                sessionKey={dhSession?.sessionKey || null}
                nextC2SCounter={nextC2S}
                lastSent={lastSent}
              />
            </div>
          )}

          {activeView === 'concepts' && (
            <div className="w-full h-full overflow-hidden">
              <SecurityConceptsView />
            </div>
          )}

          {activeView === 'mitm' && (
            <div className="w-full h-full overflow-hidden">
              <MitmDemoView />
            </div>
          )}
        </div>
      </div>

      {/* ═══ SONNER TOASTS (bottom-right) ══════════════════════ */}
      <Toaster
        position="bottom-right"
        theme="dark"
        richColors
        toastOptions={{
          style: { background: '#121826', border: '1px solid #1f2937', color: '#e5e7eb' },
        }}
      />
    </TooltipProvider>
  );
}

function uid() {
  return `${Date.now()}-${Math.random()}`;
}

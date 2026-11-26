import { ShieldCheck, ShieldAlert, Lock, HelpCircle, AlertTriangle } from 'lucide-react';
import { ScrollArea } from './components/ui/ScrollArea';
import { Card, CardHeader, CardTitle, CardContent } from './components/ui/Card';
import { Badge } from './components/ui/Badge';
import { Tooltip } from './components/ui/Tooltip';

const CIA_ITEMS = [
  {
    name: 'Confidentiality',
    status: 'No (Extension)',
    variant: 'warning',
    desc: 'Messages travel as plaintext JSON with an HMAC tag. Anyone sniffing the wire can read the text (see Wire View). Add AES-256-GCM using the DH session key for confidentiality.',
  },
  {
    name: 'Integrity',
    status: 'Yes — HMAC-SHA256',
    variant: 'success',
    desc: 'Every packet includes a 256-bit HMAC tag covering direction, counter, and message text. Modifying even 1 bit invalidates the tag.',
  },
  {
    name: 'Authenticity',
    status: 'Yes — HMAC-SHA256',
    variant: 'success',
    desc: 'Only the client and server hold the shared DH session key, so a valid HMAC tag proves the packet came from the peer.',
  },
  {
    name: 'Availability',
    status: 'Partial',
    variant: 'info',
    desc: 'Malformed packets and replays are rejected cleanly without crashing or advancing counters, though connection-level rate limiting / DoS protection is not implemented.',
  },
];

const THREATS = [
  {
    threat: 'Eavesdropping (Passive)',
    defence: 'None in HMAC-only mode (Wire View shows plaintext). DH hides the key, not the message.',
    status: 'Not covered',
    variant: 'warning',
  },
  {
    threat: 'Tampering (Active)',
    defence: 'HMAC-SHA256 verified in constant time before processing message.',
    status: 'Blocked',
    variant: 'success',
  },
  {
    threat: 'Replay Attack',
    defence: 'Per-direction monotonic counter (counter > lastAcceptedCounter).',
    status: 'Blocked',
    variant: 'success',
  },
  {
    threat: 'Forgery Attack',
    defence: '256-bit DH session key required to compute valid HMAC-SHA256 (1 in 2²⁵⁶ chance).',
    status: 'Blocked',
    variant: 'success',
  },
  {
    threat: 'Reflection Attack',
    defence: 'Direction string ("C2S" vs "S2C") bound inside HMAC input.',
    status: 'Blocked',
    variant: 'success',
  },
  {
    threat: 'Man-in-the-Middle (MITM)',
    defence: 'Plain DH is unauthenticated (see MITM Demo). Requires signatures/certificates or PSK.',
    status: 'Not covered',
    variant: 'danger',
  },
];

const REQUIREMENTS = [
  {
    title: 'Authentication',
    badge: 'Provided (Symmetric)',
    variant: 'success',
    text: 'HMAC-SHA256 authenticates every message after DH completes, proving it originated from a holder of the session key.',
  },
  {
    title: 'Integrity',
    badge: 'Provided (HMAC-SHA256)',
    variant: 'success',
    text: 'Any alteration to message text, counter, or direction causes timing-safe tag verification to fail.',
  },
  {
    title: 'Non-repudiation',
    badge: 'Not Provided',
    variant: 'danger',
    text: 'HMAC does NOT provide non-repudiation because both client and server share the exact same key — either side could have generated any valid tag. Digital signatures (e.g. RSA/ECDSA) are required for non-repudiation.',
  },
  {
    title: 'Confidentiality',
    badge: 'Not Provided',
    variant: 'warning',
    text: 'HMAC is a MAC, not encryption. Message plaintext is visible in Wire View; AES-256-GCM encryption would provide confidentiality.',
  },
];

export default function SecurityConceptsView() {
  return (
    <div className="flex flex-col h-full overflow-hidden bg-background">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 px-4 h-11 border-b border-border bg-card shrink-0">
        <span className="text-xs font-bold uppercase tracking-widest text-muted">
          Security Concepts (CO1)
        </span>
        <Badge variant="info">CIA · Threats · Requirements</Badge>
      </div>

      <ScrollArea className="flex-1 min-h-0">
        <div className="max-w-5xl mx-auto p-4 pb-8 flex flex-col gap-5">
          {/* CIA Triad + Authenticity */}
          <section className="space-y-3">
            <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
              <ShieldCheck size={16} className="text-primary" />
              CIA Triad &amp; Authenticity — Provided by This Project?
            </h2>
            <div className="grid grid-cols-1 2col:grid-cols-2 3col:grid-cols-4 gap-3">
              {CIA_ITEMS.map((item) => (
                <Card key={item.name}>
                  <CardContent className="p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-bold text-foreground">{item.name}</span>
                      <Badge variant={item.variant}>{item.status}</Badge>
                    </div>
                    <p className="text-xs text-muted leading-relaxed">{item.desc}</p>
                  </CardContent>
                </Card>
              ))}
            </div>
          </section>

          {/* Threat-to-Defence Table */}
          <section className="space-y-3">
            <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
              <ShieldAlert size={16} className="text-primary" />
              Threat-to-Defence Mapping
            </h2>
            <Card>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border text-muted uppercase tracking-wider">
                      <th className="py-3 px-4 font-bold">Threat</th>
                      <th className="py-3 px-4 font-bold">Defence in This Project</th>
                      <th className="py-3 px-4 font-bold">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {THREATS.map((row) => (
                      <tr key={row.threat} className="hover:bg-background/60">
                        <td className="py-3 px-4 font-semibold text-foreground whitespace-nowrap">{row.threat}</td>
                        <td className="py-3 px-4 text-muted">{row.defence}</td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <Badge variant={row.variant}>{row.status}</Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </section>

          {/* Security Requirements */}
          <section className="space-y-3">
            <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
              <Lock size={16} className="text-primary" />
              Security Requirements
            </h2>
            <div className="grid grid-cols-1 2col:grid-cols-2 gap-3">
              {REQUIREMENTS.map((req) => (
                <Card key={req.title}>
                  <CardContent className="p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-bold text-foreground">{req.title}</span>
                      <Badge variant={req.variant}>{req.badge}</Badge>
                    </div>
                    <p className="text-xs text-muted leading-relaxed">{req.text}</p>
                  </CardContent>
                </Card>
              ))}
            </div>
          </section>

          {/* Limitations & Future Work */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <AlertTriangle size={14} className="text-warning" />
                Limitations &amp; Future Work
              </CardTitle>
              <Tooltip tip="Honest scope of a Practical 5 + Practical 8 prototype vs production TLS 1.3.">
                <HelpCircle size={14} className="text-muted cursor-help" />
              </Tooltip>
            </CardHeader>
            <CardContent className="grid grid-cols-1 2col:grid-cols-3 gap-3 text-xs text-muted">
              <div className="rounded-lg border border-border bg-background p-3 space-y-1">
                <div className="font-bold text-foreground">1. Unauthenticated Key Exchange</div>
                <p>Plain DH does not verify peer identity, leaving it open to MITM. Fix: sign DH public keys with RSA/ECDSA certificates (TLS).</p>
              </div>
              <div className="rounded-lg border border-border bg-background p-3 space-y-1">
                <div className="font-bold text-foreground">2. No Message Encryption</div>
                <p>HMAC protects integrity/authenticity only. Fix: encrypt payloads with AES-256-GCM using a key derived via HKDF from the DH secret.</p>
              </div>
              <div className="rounded-lg border border-border bg-background p-3 space-y-1">
                <div className="font-bold text-foreground">3. No Key Rotation</div>
                <p>One session key is used for the entire WebSocket lifetime. Fix: periodically re-run ephemeral DH (ratcheting) for forward secrecy.</p>
              </div>
            </CardContent>
          </Card>
        </div>
      </ScrollArea>
    </div>
  );
}

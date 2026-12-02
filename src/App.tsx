import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { analyzePassword, generateStrongPassword } from './utils/securityEngines';

const EFF_WORDS = [
  'cloud', 'harbor', 'vertex', 'cipher', 'photon', 'granite', 'beacon', 'timber',
  'quartz', 'nebula', 'falcon', 'cobalt', 'orbit', 'meadow', 'summit', 'velvet',
];

function generatePassphrase(wordCount = 4) {
  const arr = new Uint32Array(wordCount + 1);
  crypto.getRandomValues(arr);
  const words = Array.from({ length: wordCount }, (_, i) => EFF_WORDS[arr[i] % EFF_WORDS.length]);
  return `${words.join('-')}-${(arr[wordCount] % 90) + 10}!`;
}

export default function App() {
  const [password, setPassword] = useState('AbhayCloud#2026!');
  const [showPw, setShowPw] = useState(false);
  const [policy, setPolicy] = useState('soc2');
  const [copied, setCopied] = useState(false);

  const audit = useMemo(() => analyzePassword(password), [password]);

  const compliancePass = useMemo(() => {
    if (policy === 'nist') return password.length >= 12 && !audit.inBreachList;
    if (policy === 'pci') return password.length >= 12 && audit.score >= 80;
    return audit.score >= 85;
  }, [policy, password.length, audit]);

  const copyPassword = async () => {
    try {
      await navigator.clipboard.writeText(password);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const exportAudit = () => {
    const report = {
      platform: 'PassVault Enterprise Auditor',
      policy,
      score: audit.score,
      entropyBits: audit.entropyBits,
      verdict: audit.verdict,
      crackTimeEstimate: audit.crackTime,
      compliancePass,
      rules: audit.rules,
      generatedAt: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'passvault-audit.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#060b10] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#060b10]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-emerald-400 to-cyan-400 text-slate-950 shadow-lg shadow-emerald-500/20">
              <KeyRound className="h-5 w-5" />
            </span>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">
                PassVault Enterprise
              </h1>
              <p className="font-mono text-[11px] text-emerald-400">
                Password Strength, Entropy &amp; Breach Policy Auditor · by Abhay Naik
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={exportAudit}
            className="inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-3.5 py-2 font-mono text-xs font-semibold text-emerald-300 transition hover:bg-emerald-400/20"
          >
            <Download className="h-3.5 w-3.5" />
            Export Policy Report
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        {/* Compliance Policy Selector */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/10 bg-[#0b121b] p-4">
          <div className="flex items-center gap-2 font-mono text-xs text-slate-300">
            <Lock className="h-4 w-4 text-emerald-400" />
            <span>Compliance Standard:</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {[
              { id: 'soc2', label: 'SOC2 Enterprise (85+)' },
              { id: 'pci', label: 'PCI-DSS 4.0 (12+ chars)' },
              { id: 'nist', label: 'NIST 800-63B (Length + No Breach)' },
            ].map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setPolicy(p.id)}
                className={`rounded-xl px-3.5 py-1.5 font-mono text-xs font-semibold transition ${
                  policy === p.id
                    ? 'bg-emerald-400 text-slate-950'
                    : 'border border-white/10 bg-white/5 text-slate-300 hover:bg-white/10'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
          {/* Left Input & Generator */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            className="space-y-5 rounded-2xl border border-white/10 bg-[#0b121b] p-6 lg:col-span-7"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-lg font-bold text-white">Credential Evaluator</h2>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setPassword(generateStrongPassword(16))}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-400 px-3 py-1.5 font-mono text-[11px] font-bold text-slate-950 hover:bg-emerald-300"
                >
                  <RefreshCw className="h-3.5 w-3.5" /> Random 16-Char
                </button>
                <button
                  type="button"
                  onClick={() => setPassword(generatePassphrase(4))}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-sky-400/30 bg-sky-400/10 px-3 py-1.5 font-mono text-[11px] font-semibold text-sky-300 hover:bg-sky-400/20"
                >
                  Generate Passphrase
                </button>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <input
                  type={showPw ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Type or generate a password..."
                  className="w-full rounded-xl border border-white/15 bg-black/50 py-3.5 pr-11 pl-4 font-mono text-sm text-white outline-none focus:border-emerald-400"
                />
                <button
                  type="button"
                  onClick={() => setShowPw((s) => !s)}
                  aria-label="Toggle visibility"
                  className="absolute top-1/2 right-3 -translate-y-1/2 text-slate-400 hover:text-white"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              <button
                type="button"
                onClick={copyPassword}
                aria-label="Copy password"
                className="flex h-12 w-12 items-center justify-center rounded-xl border border-white/15 bg-white/5 text-slate-200 transition hover:border-emerald-400 hover:text-emerald-300"
              >
                {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
              </button>
            </div>

            <div className="h-3 w-full overflow-hidden rounded-full bg-white/10">
              <div
                className={`h-full transition-all duration-300 ${
                  audit.score >= 85
                    ? 'bg-emerald-400'
                    : audit.score >= 60
                      ? 'bg-amber-400'
                      : 'bg-rose-500'
                }`}
                style={{ width: `${audit.score}%` }}
              />
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Stat label="Strength Score" value={`${audit.score}/100`} />
              <Stat label="Entropy" value={`${audit.entropyBits} bits`} />
              <Stat label="GPU Crack Time" value={audit.crackTime} />
              <Stat
                label="Compliance"
                value={compliancePass ? 'COMPLIANT' : 'NON-COMPLIANT'}
                highlight={compliancePass ? 'text-emerald-400' : 'text-rose-400'}
              />
            </div>
          </motion.div>

          {/* Right Rules & Breach Check */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.05 }}
            className="space-y-4 rounded-2xl border border-white/10 bg-[#0b121b] p-6 lg:col-span-5"
          >
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-2 font-display text-base font-bold text-white">
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
                Rule &amp; Breach Validation
              </h3>
              <span
                className={`rounded-full px-3 py-0.5 font-mono text-[11px] font-bold ${
                  audit.score >= 85
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : audit.score >= 60
                      ? 'bg-amber-500/15 text-amber-300'
                      : 'bg-rose-500/15 text-rose-300'
                }`}
              >
                {audit.verdict}
              </span>
            </div>

            <div className="space-y-2.5">
              {audit.rules.map((r) => (
                <div
                  key={r.label}
                  className="flex items-center gap-2.5 rounded-xl border border-white/5 bg-black/40 px-3.5 py-2.5 text-xs"
                >
                  {r.pass ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  )}
                  <span className={r.pass ? 'text-slate-200' : 'text-rose-300'}>{r.label}</span>
                </div>
              ))}
            </div>

            <p className="font-mono text-[11px] text-slate-500">
              100% client-side evaluation using Web Crypto API — credentials never leave your browser.
            </p>
          </motion.div>
        </div>
      </main>
    </div>
  );
}

function Stat({ label, value, highlight = 'text-white' }) {
  return (
    <div className="rounded-xl border border-white/10 bg-black/40 p-3">
      <p className="font-mono text-[10px] text-slate-400 uppercase">{label}</p>
      <p className={`mt-1 font-display text-sm font-bold ${highlight}`}>{value}</p>
    </div>
  );
}

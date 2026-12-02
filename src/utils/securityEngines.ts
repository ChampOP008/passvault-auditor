export interface PasswordRuleResult {
  label: string;
  pass: boolean;
}

export interface PasswordAuditReport {
  score: number;
  entropyBits: number;
  crackTime: string;
  verdict: 'Empty' | 'Compromised (Breached)' | 'Enterprise Strong' | 'Moderate' | 'Weak';
  inBreachList: boolean;
  rules: PasswordRuleResult[];
}

const COMMON_BREACHED = new Set<string>([
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111',
  '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein',
  'shadow', 'master', '666666', 'qwertyuiop', '123321', 'mustang', '1234567890',
  'admin', 'admin123', 'password123', 'welcome', 'iloveyou', 'pass@123', 'root123',
]);

function formatCrackTime(seconds: number): string {
  if (seconds < 1) return 'Instant (< 1 sec)';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
  const years = seconds / 31536000;
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1e6) return `${(years / 1000).toFixed(1)}k years`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
  return 'Centuries (1B+ years)';
}

export function analyzePassword(pw: string): PasswordAuditReport {
  const lower = pw.toLowerCase();
  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasDigit = /\d/.test(pw);
  const hasSymbol = /[^A-Za-z0-9]/.test(pw);
  const hasMinLen = pw.length >= 12;
  const noRepeatSeq =
    !/(.)\1{2,}/.test(pw) &&
    !/(012|123|234|345|456|567|678|789|qwe|asd|zxc)/i.test(pw);
  const inBreachList = COMMON_BREACHED.has(lower);

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 32;

  const entropyBits = pw.length && pool ? Math.round(pw.length * Math.log2(pool)) : 0;
  const effectiveEntropy = inBreachList ? Math.min(12, entropyBits) : entropyBits;
  const guessesPerSec = 1e10; // 10 billion GPU guesses/sec
  const crackSeconds = effectiveEntropy > 0 ? Math.pow(2, effectiveEntropy - 1) / guessesPerSec : 0;

  let score = 0;
  if (pw.length >= 8) score += 15;
  if (hasMinLen) score += 20;
  if (hasLower && hasUpper) score += 20;
  if (hasDigit) score += 15;
  if (hasSymbol) score += 20;
  if (noRepeatSeq && pw.length > 0) score += 10;
  if (inBreachList) score = Math.min(score, 10);

  const verdict: PasswordAuditReport['verdict'] =
    pw.length === 0
      ? 'Empty'
      : inBreachList
        ? 'Compromised (Breached)'
        : score >= 85
          ? 'Enterprise Strong'
          : score >= 60
            ? 'Moderate'
            : 'Weak';

  return {
    score,
    entropyBits: effectiveEntropy,
    crackTime: pw.length ? formatCrackTime(crackSeconds) : '—',
    verdict,
    inBreachList,
    rules: [
      { label: 'At least 12 characters', pass: hasMinLen },
      { label: 'Uppercase & lowercase letters', pass: hasLower && hasUpper },
      { label: 'Numeric digits (0–9)', pass: hasDigit },
      { label: 'Special symbols (!@#$...)', pass: hasSymbol },
      { label: 'No keyboard/repeating patterns', pass: pw.length > 0 && noRepeatSeq },
      { label: 'Not in known breach dictionary', pass: pw.length > 0 && !inBreachList },
    ],
  };
}

export function generateStrongPassword(length = 16): string {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+';
  const arr = new Uint32Array(length);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => charset[n % charset.length]).join('');
}

// Severity normalization. GHSA records carry a label in database_specific;
// other sources carry a CVSS vector. We compute the CVSS v3.1 base score from
// the vector rather than trusting a copied number, and fall back to the label.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};

export function cvssV3Score(vector) {
  if (typeof vector !== 'string' || !vector.startsWith('CVSS:3')) return null;
  const p = {};
  for (const kv of vector.split('/').slice(1)) {
    const [k, v] = kv.split(':');
    if (k) p[k] = v;
  }
  if (!['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'].every((k) => p[k])) return null;
  const changed = p.S === 'C';
  const av = W.AV[p.AV], ac = W.AC[p.AC], pr = W.PR[changed ? 'C' : 'U'][p.PR], ui = W.UI[p.UI];
  const c = W.C[p.C], i = W.I[p.I], a = W.A[p.A];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploit = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  const base = changed ? Math.min(1.08 * (impact + exploit), 10) : Math.min(impact + exploit, 10);
  return Math.ceil(base * 10) / 10;
}

const RANK = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 };

export function severityOf(advisory) {
  let score = null, vector = null;
  for (const s of advisory.severity || []) {
    if (s && typeof s.type === 'string' && s.type.startsWith('CVSS_V3') && s.score) {
      const computed = cvssV3Score(s.score);
      if (computed !== null) { score = computed; vector = s.score; break; }
    }
  }
  let label = String((advisory.database_specific && advisory.database_specific.severity) || '').toUpperCase();
  if (!label && score !== null) label = score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MODERATE' : 'LOW';
  if (!label) label = 'UNKNOWN';
  return { label: label === 'MEDIUM' ? 'MODERATE' : label, rank: RANK[label] || 0, score, vector };
}

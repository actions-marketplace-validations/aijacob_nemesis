import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { fingerprint } from '../scan/engine.js';
import { verifyFindings } from '../verify/verifier.js';
import { Model } from '../llm/providers.js';
import { readText, safeJoin, toPosix } from '../util/fs.js';
import { redact } from '../util/redact.js';
import { saveRun, summarize, suppressedSet } from '../store.js';
import { finish } from './scan.js';
import { log, sevRank } from '../util/log.js';
import { setOffline } from '../util/net.js';
import pkg from '../version.js';

export const HELP = `nemesis import <report...> [--path <repo>] [options]

Bring in what other scanners found, remove duplicates, let the model check each
one against your code, and fix the real ones with "nemesis fix".

Reads
  SARIF 2.1.0     Semgrep, Opengrep, CodeQL, Trivy, Checkov, zizmor, Snyk, Bandit, gosec and most others
  Gitleaks JSON   gitleaks detect --report-format json
  Semgrep JSON    semgrep --json

Options
  --path <repo>    the repository the report is about (default: current folder)
  --no-verify      only merge and list, no model calls
  --format, -o, --fail-on, --max-verify, --no-consensus, --offline   as in scan

Example
  semgrep scan --sarif -o semgrep.sarif; zizmor --format sarif . > zizmor.sarif
  nemesis import semgrep.sarif zizmor.sarif
`;

const MAX_REPORT = 100 * 1024 * 1024;
const MAX_FINDINGS = 20000;

// A report is somebody else's text. Control characters could repaint the terminal, and secrets may be quoted in it.
// nemesis-ignore NMS-WEB-063
const clean = (s, n = 400) => redact(String(s ?? '')).replace(/\u001b\[[0-9;?]*[A-Za-z]/g, '').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);

const fromScore = (n) => (n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : n > 0 ? 'low' : 'info');
const LEVEL = { error: 'high', warning: 'medium', note: 'low', none: 'info' };
const WORD = { critical: 'critical', high: 'high', error: 'high', medium: 'medium', moderate: 'medium', warning: 'medium', low: 'low', info: 'info', informational: 'info', note: 'low' };

/** Turn one report into plain records: { tool, rule, title, severity, cwe, file, line, message }. */
export function parseReport(data, name = 'report') {
  if (Array.isArray(data)) {
    if (data.length && !data.every((x) => x && (x.RuleID || x.ruleID) && (x.File || x.file))) throw new Error(`${name}: not a report format I know`);
    return data.map((x) => ({ tool: 'gitleaks', rule: x.RuleID || x.ruleID, title: x.Description || x.description || 'Hardcoded secret', severity: 'high', cwe: 'CWE-798', file: x.File || x.file, line: x.StartLine || x.startLine || 1, message: x.Commit ? `Found in commit ${String(x.Commit).slice(0, 12)}. Removing it from the code is not enough: rotate it.` : 'Rotate this credential.', secret: true }));
  }
  if (Array.isArray(data?.runs)) return data.runs.flatMap(sarifRun);
  if (Array.isArray(data?.results) && data.results.every((r) => r?.check_id && r?.path)) {
    return data.results.map((r) => ({ tool: 'semgrep', rule: r.check_id, title: r.extra?.message, severity: WORD[String(r.extra?.metadata?.impact || r.extra?.severity || '').toLowerCase()] || 'medium', cwe: cweOf(r.extra?.metadata?.cwe), file: r.path, line: r.start?.line || 1, message: r.extra?.message }));
  }
  throw new Error(`${name}: not a report format I know (SARIF, Gitleaks JSON or Semgrep JSON)`);
}

const cweOf = (x) => {
  const m = JSON.stringify(x ?? '').match(/CWE-?0*(\d{1,5})/i);
  return m ? `CWE-${m[1]}` : undefined;
};

function sarifRun(run) {
  const driver = run?.tool?.driver || {};
  const extensions = Array.isArray(run?.tool?.extensions) ? run.tool.extensions : [];
  const rules = new Map([driver, ...extensions].flatMap((d) => (Array.isArray(d.rules) ? d.rules : [])).map((r) => [r.id, r]));
  const out = [];
  for (const r of Array.isArray(run?.results) ? run.results : []) {
    if (r.kind && r.kind !== 'fail' && r.kind !== 'review' && r.kind !== 'open') continue;
    if (Array.isArray(r.suppressions) && r.suppressions.some((s) => s?.status !== 'rejected' && s?.status !== 'underReview')) continue;
    const id = r.ruleId || r.rule?.id || driver.rules?.[r.ruleIndex]?.id || 'unknown';
    const rule = rules.get(id) || {};
    const loc = r.locations?.[0]?.physicalLocation;
    const uri = loc?.artifactLocation?.uri || run.artifacts?.[loc?.artifactLocation?.index]?.location?.uri;
    if (!uri) continue;
    const score = Number(r.properties?.['security-severity'] ?? rule.properties?.['security-severity']);
    const word = WORD[String(r.properties?.severity || rule.properties?.['problem.severity'] || '').toLowerCase()];
    const level = r.level || rule.defaultConfiguration?.level || 'warning';
    out.push({
      tool: driver.name || 'sarif',
      rule: id,
      title: rule.shortDescription?.text || rule.name || r.message?.text || id,
      severity: Number.isFinite(score) && score > 0 ? fromScore(score) : word || LEVEL[level] || 'medium',
      cwe: cweOf([rule.properties?.tags, rule.relationships, r.taxa, rule.properties?.cwe]),
      file: uri,
      line: loc.region?.startLine || 1,
      message: r.message?.text || rule.fullDescription?.text,
      trace: (r.codeFlows?.[0]?.threadFlows?.[0]?.locations || []).map((x) => x.location?.physicalLocation).filter(Boolean).map((p) => ({ file: p.artifactLocation?.uri, line: p.region?.startLine })).filter((p) => p.file && p.line),
    });
  }
  return out;
}

/** A path from a report, made relative to the repository. Null when it points outside. */
export function repoPath(root, uri) {
  let p = String(uri).replace(/\\/g, '/');
  if (/^file:/i.test(p)) p = p.replace(/^file:\/*(?=[A-Za-z]:)/i, '').replace(/^file:\/\/(?:localhost)?/i, '');
  try {
    p = decodeURIComponent(p);
  } catch {
    /* a literal % in a file name */
  }
  if (/^[a-z][a-z\d+.-]*:\/\//i.test(p) || p.includes('\0')) return null;
  const abs = path.resolve(root);
  if (path.isAbsolute(p)) p = path.relative(abs, p);
  try {
    return toPosix(path.relative(abs, safeJoin(abs, p)));
  } catch {
    return null;
  }
}

/** Two tools that report the same weakness on the same line give one finding that names both. */
export function mergeFindings(root, records) {
  const byPlace = new Map();
  let outside = 0;
  const cache = new Map();
  const linesOf = (rel) => {
    if (!cache.has(rel)) {
      let t = null;
      try {
        t = readText(safeJoin(root, rel));
      } catch {
        /* deleted or renamed since the report was written */
      }
      cache.set(rel, t === null ? null : t.split(/\r?\n/));
    }
    return cache.get(rel);
  };
  for (const r of records.slice(0, MAX_FINDINGS)) {
    const file = repoPath(root, r.file);
    if (!file) {
      outside++;
      continue;
    }
    const lines = linesOf(file);
    const line = Math.max(1, Math.floor(Number(r.line)) || 1);
    const code = lines?.[line - 1] || '';
    const tool = clean(r.tool, 40);
    // Some tools repeat their own name in the rule id.
    const rule = clean(r.rule, 120).replace(new RegExp(`^${tool.replace(/[^\w-]/g, '.')}/`, 'i'), '');
    const key = `${file}:${line}:${r.cwe || rule}`;
    const old = byPlace.get(key);
    if (old) {
      if (!old.reportedBy.includes(tool)) old.reportedBy.push(tool);
      if (sevRank(r.severity) > sevRank(old.severity)) old.severity = r.severity;
      continue;
    }
    byPlace.set(key, {
      id: fingerprint(`${tool}/${rule}`, file, code || String(line)),
      ruleId: `${tool}/${rule}`.replace(/\s+/g, '-'),
      title: (clean(r.title, 160) === rule ? clean(r.message, 160) : clean(r.title, 160)) || rule,
      severity: r.severity,
      category: 'imported',
      cwe: r.cwe,
      file,
      line,
      column: 1,
      snippet: r.secret ? '' : clean(code.trim(), 300),
      confidence: 0.6,
      source: 'import',
      reportedBy: [tool],
      status: 'unverified',
      missing: lines === null || line > lines.length || undefined,
      ...(r.trace?.length ? { trace: r.trace.map((s) => ({ file: repoPath(root, s.file), line: s.line, code: '' })).filter((s) => s.file) } : {}),
      verification: { explanation: clean(r.message, 600) },
    });
  }
  return { findings: [...byPlace.values()], outside };
}

export async function importCommand(args) {
  if (!args._.length) throw new Error('which report? nemesis import semgrep.sarif gitleaks.json');
  const root = path.resolve(String(args.path || '.'));
  const cfg = loadConfig(root, args);
  if (cfg.offline) {
    setOffline(true);
    cfg.verify = false;
  }
  const startedAt = new Date().toISOString();
  const records = [];
  const notes = [];
  for (const file of args._) {
    const abs = path.resolve(file);
    if (fs.statSync(abs).size > MAX_REPORT) throw new Error(`${file} is larger than 100 MB`);
    let data;
    try {
      data = JSON.parse(fs.readFileSync(abs, 'utf8').replace(/^\uFEFF/, ''));
    } catch {
      throw new Error(`${file} is not valid JSON`);
    }
    const found = parseReport(data, path.basename(file));
    records.push(...found);
    log.ok(`${path.basename(file)}: ${found.length} finding(s)`);
  }
  if (records.length > MAX_FINDINGS) notes.push(`Only the first ${MAX_FINDINGS} findings were read.`);
  const { findings: merged, outside } = mergeFindings(root, records);
  if (outside) notes.push(`${outside} finding(s) point outside this repository and were left out. Use --path to name the right folder.`);
  const known = suppressedSet(root);
  const findings = merged.filter((f) => !known.has(f.id));
  if (merged.length > findings.length) notes.push(`${merged.length - findings.length} finding(s) were accepted earlier (nemesis suppress).`);
  const gone = findings.filter((f) => f.missing);
  if (gone.length) notes.push(`${gone.length} finding(s) name a file or line that no longer exists. The report may be older than the code.`);

  let model = null;
  if (cfg.verify) {
    model = new Model(cfg);
    if (!model.available) {
      notes.push('No model connected, so these are as unverified as the reports they came from (nemesis models).');
      model = null;
    }
  }
  if (model) {
    log.step(`Verifying with ${model.label()}${cfg.consensus ? ' + consensus' : ''}`);
    const { skipped } = await verifyFindings(root, findings.filter((f) => !f.missing), model, cfg);
    if (skipped) notes.push(`${skipped} lower-ranked finding(s) were not verified (raise --max-verify).`);
    log.ok(`Verified · ${model.usage.calls} model call(s)`);
  }
  findings.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  const run = {
    kind: 'import',
    tool: { name: 'nemesis', version: pkg.version },
    target: root,
    startedAt,
    finishedAt: new Date().toISOString(),
    model: model ? model.label() : null,
    usage: model ? model.usage : null,
    stats: { reports: args._.map((f) => path.basename(f)), read: records.length, merged: merged.length },
    findings,
    summary: summarize(findings.filter((f) => f.status !== 'false_positive')),
    notes,
  };
  run.summary.false_positive = findings.filter((f) => f.status === 'false_positive').length;
  saveRun(root, run);
  log.ok(`${records.length} reported, ${merged.length} after merging duplicates`);
  return finish(run, args, cfg);
}

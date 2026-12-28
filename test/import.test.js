import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parseReport, mergeFindings, repoPath } from '../src/commands/import.js';
import { parseKev, parseEpss, exploitData, annotate, exploitText } from '../src/deps/exploited.js';
import { parseLockfile } from '../src/deps/parsers.js';
import { toSarif } from '../src/report/sarif.js';
import { redact } from '../src/util/redact.js';
import { PROVIDER_KEYS } from '../src/scan/rules/providers.js';
import { scanText } from '../src/scan/engine.js';
import { cli, cliAsync, tmpdir, fake } from './helpers/util.js';

const sarif = (name, results, rules = []) => ({ version: '2.1.0', runs: [{ tool: { driver: { name, rules } }, results }] });
const result = (ruleId, uri, startLine, extra = {}) => ({ ruleId, message: { text: `${ruleId} says so` }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }], ...extra });

function repo() {
  const dir = tmpdir();
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src/a.js'), "const x = 1;\ndb.query('SELECT ' + req.query.a);\n");
  return dir;
}

test('SARIF, Gitleaks and Semgrep reports are read', () => {
  const s = parseReport(sarif('CodeQL', [result('js/sql-injection', 'src/a.js', 2)], [{ id: 'js/sql-injection', shortDescription: { text: 'SQL injection' }, properties: { 'security-severity': '9.1', tags: ['external/cwe/cwe-089'] } }]));
  assert.deepEqual([s[0].tool, s[0].severity, s[0].cwe, s[0].line], ['CodeQL', 'critical', 'CWE-89', 2]);
  const g = parseReport([{ RuleID: 'aws', Description: 'AWS key', File: 'x', StartLine: 4, Commit: 'abcdef0123456789' }]);
  assert.match(g[0].message, /commit abcdef012345/);
  const m = parseReport({ results: [{ check_id: 'r', path: 'a.py', start: { line: 3 }, extra: { message: 'm', severity: 'ERROR', metadata: { cwe: ['CWE-78: x'] } } }] });
  assert.deepEqual([m[0].severity, m[0].cwe], ['high', 'CWE-78']);
  assert.throws(() => parseReport({ hello: 1 }, 'x.json'), /not a report format/);
  assert.throws(() => parseReport([{ a: 1 }], 'x.json'), /not a report format/);
});

test('suppressed, passing and place-less SARIF results are left out', () => {
  const r = parseReport(sarif('T', [result('a', 'x', 1, { suppressions: [{ kind: 'inSource' }] }), result('b', 'x', 1, { kind: 'pass' }), { ruleId: 'c', message: { text: '' } }, result('d', 'x', 1)]));
  assert.deepEqual(r.map((x) => x.rule), ['d']);
});

test('two tools with the same weakness on the same line give one finding', () => {
  const dir = repo();
  const rules = [{ id: 'r1', properties: { tags: ['CWE-89'] } }, { id: 'r2', properties: { tags: ['cwe-89'], 'security-severity': '9.5' } }];
  const recs = [...parseReport(sarif('Semgrep', [result('r1', 'src/a.js', 2)], rules)), ...parseReport(sarif('CodeQL', [result('r2', `file://${dir}/src/a.js`, 2)], rules))];
  const { findings } = mergeFindings(dir, recs);
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].reportedBy, ['Semgrep', 'CodeQL']);
  assert.equal(findings[0].severity, 'critical');
  assert.match(findings[0].snippet, /db\.query/);
});

test('a report cannot point outside the repository or paint the terminal', () => {
  const dir = repo();
  for (const uri of ['../../etc/passwd', '/etc/passwd', 'file:///etc/passwd', 'https://x.example/a.js', '..%2f..%2fetc/passwd', 'a\0b']) assert.equal(repoPath(dir, uri), null, uri);
  assert.equal(repoPath(dir, 'src\\a.js'), 'src/a.js');
  const { findings, outside } = mergeFindings(dir, parseReport(sarif('T\u001b[31m', [result('r\u001b]0;x\u0007', 'src/a.js', 1, { message: { text: `\u001b[2Jhello \u202e${fake.github()}` } }), result('x', '../../etc/passwd', 1)])));
  assert.equal(outside, 1);
  const all = JSON.stringify(findings);
  assert.doesNotMatch(all, /\\u001b|\u202e|\\u0007/);
  assert.ok(!all.includes(fake.github()));
});

test('nemesis import works from the command line and feeds the other commands', () => {
  const dir = repo();
  const file = path.join(dir, 'r.sarif');
  fs.writeFileSync(file, JSON.stringify(sarif('Semgrep', [result('sql', 'src/a.js', 2, { level: 'error' }), result('gone', 'src/old.js', 9)])));
  const r = cli(['import', file, '--path', dir, '--no-verify', '--format', 'json', '--fail-on', 'high']);
  assert.equal(r.code, 1, r.stderr);
  const run = JSON.parse(r.stdout);
  assert.equal(run.kind, 'import');
  assert.equal(run.findings.length, 2);
  assert.ok(run.notes.some((n) => /no longer exists/.test(n)));
  assert.match(cli(['findings', '--path', dir]).stdout, /Semgrep\/sql/);
  assert.equal(cli(['import', path.join(dir, 'src/a.js'), '--path', dir]).code, 2);
});

test('the exploited-now lists are parsed and explained', async () => {
  const kev = parseKev({ vulnerabilities: [{ cveID: 'CVE-2025-0001', dateAdded: '2025-02-01', knownRansomwareCampaignUse: 'Known' }, { cveID: '<script>' }] });
  const epss = parseEpss({ data: [{ cve: 'CVE-2025-0002', epss: '0.42' }, { cve: 'CVE-2025-0003', epss: 'x' }] });
  assert.equal(kev.size, 1);
  assert.equal(epss.size, 1);
  const a = annotate({ id: 'GHSA-1', aliases: ['CVE-2025-0001'] }, { kev, epss });
  const b = annotate({ id: 'CVE-2025-0002' }, { kev, epss });
  assert.match(exploitText([b, a]), /CVE-2025-0001.*ransomware/);
  assert.match(exploitText([b]), /42%/);
  assert.equal(exploitText([{ id: 'x' }]), '');
  const seen = [];
  const ok = await exploitData(['CVE-2025-0001', 'CVE-2025-0001', 'CVE-2025-0002'], { fetcher: async (u) => { seen.push(u); return { ok: true, data: /cisa/.test(u) ? { vulnerabilities: [{ cveID: 'CVE-2025-0001' }] } : { data: [] } }; } });
  assert.equal(ok.kev.size, 1);
  assert.equal(seen.length, 2);
  const down = await exploitData(['CVE-2025-0001'], { fetcher: async () => { throw new Error('offline'); } });
  assert.equal(down.notes.length, 2);
});

test('install scripts are read from the npm lockfile', () => {
  const dir = tmpdir();
  const f = path.join(dir, 'package-lock.json');
  fs.writeFileSync(f, JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': { version: '1.0.0', hasInstallScript: true }, 'node_modules/b': { version: '1.0.0' } } }));
  assert.deepEqual(parseLockfile(f, 'package-lock.json').map((p) => [p.name, p.installScript]), [['a', true], ['b', undefined]]);
});

// One made-up key per provider, put together here so the repository never holds a key-shaped string.
const pick = (set, n) => Array.from({ length: n }, (_, i) => set[(i * 7 + 3) % set.length]).join('');
const HEX = '0123456789abcdef';
const MIX = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const SAMPLE = {
  'gitlab-token': () => 'gl' + 'pat-' + pick(MIX, 20), 'pypi-token': () => 'py' + 'pi-AgE' + pick(MIX, 90), 'rubygems-token': () => 'ruby' + 'gems_' + pick(HEX, 48), 'crates-token': () => 'cargo c' + 'io' + pick(MIX, 32),
  'docker-token': () => 'dckr' + '_pat_' + pick(MIX, 27), 'jfrog-token': () => 'AK' + 'Cp' + pick(MIX, 69), 'buildkite-token': () => 'bk' + 'ua_' + pick(HEX, 40), 'circleci-token': () => 'CCI' + 'PAT_' + pick(MIX, 22) + '_' + pick(HEX, 40),
  'atlassian-token': () => 'ATA' + 'TT3' + pick(MIX, 186), 'aws-bedrock-key': () => 'AB' + 'SK' + pick(MIX, 128), 'azure-client-secret': () => 'abc' + '8Q~' + pick(MIX, 34), 'azure-storage-key': () => 'Account' + 'Key=' + pick(MIX, 86) + '==',
  'google-oauth-secret': () => 'GOC' + 'SPX-' + pick(MIX, 28), 'cloudflare-token': () => 'cf' + 'ut_' + pick(MIX, 40) + pick(HEX, 8), 'digitalocean-token': () => 'do' + 'p_v1_' + pick(HEX, 64), 'heroku-key': () => 'HR' + 'KU-AA' + pick(MIX, 58),
  'fly-token': () => 'fo' + '1_' + pick(MIX, 43), 'vercel-token': () => 'vercel' + '_blob_rw_' + pick(MIX, 16) + '_' + pick(MIX, 30), 'netlify-token': () => 'nf' + 'p_' + pick(MIX, 36), 'render-key': () => 'rn' + 'd_' + pick(MIX, 32),
  'tailscale-key': () => 'tskey' + '-auth-' + pick(MIX, 12) + 'CNTRL-' + pick(MIX, 32), 'terraform-token': () => pick(MIX, 14) + '.atlas' + 'v1.' + pick(MIX, 67), 'pulumi-token': () => 'pu' + 'l-' + pick(HEX, 40), 'vault-token': () => 'hv' + 's.' + pick(MIX, 95),
  'doppler-token': () => 'dp' + '.pt.' + pick(MIX, 43), 'onepassword-token': () => 'ops' + '_eyJ' + pick(MIX, 260), 'age-key': () => 'AGE-SECRET' + '-KEY-1' + pick('QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L', 58), 'supabase-key': () => 'sb' + '_secret_' + pick(MIX, 31),
  'neon-key': () => 'na' + 'pi_' + pick('abcdefghijklmnopqrstuvwxyz0123456789', 64), 'planetscale-token': () => 'pscale' + '_pw_' + pick(MIX, 43), 'databricks-token': () => 'da' + 'pi' + pick(HEX, 32), 'airtable-token': () => 'pa' + 't' + pick(MIX, 14) + '.' + pick(HEX, 64),
  'notion-token': () => 'nt' + 'n_' + pick('0123456789', 11) + pick(MIX, 35), 'openrouter-key': () => 'sk-' + 'or-v1-' + pick(HEX, 64), 'groq-key': () => 'gs' + 'k_' + pick(MIX, 52), 'xai-key': () => 'xa' + 'i-' + pick(MIX, 80),
  'perplexity-key': () => 'pp' + 'lx-' + pick(MIX, 48), 'replicate-token': () => 'r' + '8_' + pick(MIX, 37), 'langsmith-key': () => 'lsv2' + '_pt_' + pick(HEX, 32) + '_' + pick(HEX, 10), 'elevenlabs-key': () => 's' + 'k_' + pick(HEX, 48),
  'pinecone-key': () => 'pc' + 'sk_' + pick(MIX, 6) + '_' + pick(MIX, 62), 'stripe-webhook-secret': () => 'wh' + 'sec_' + pick(MIX, 32), 'square-token': () => 'sq0' + 'atp-' + pick(MIX, 22), 'shopify-token': () => 'sh' + 'pat_' + pick(HEX, 32),
  'paypal-braintree-token': () => 'access_token' + '$production$' + pick('abcdefghijklmnop0123456789', 16) + '$' + pick(HEX, 32), 'meta-token': () => 'facebook EA' + 'A' + pick(MIX, 120), 'telegram-token': () => '1234567' + '890:AA' + pick(MIX, 33),
  'discord-webhook': () => 'https://discord' + '.com/api/webhooks/123456789012345678/' + pick(MIX, 68), 'discord-bot-token': () => 'discord M' + pick(MIX, 25) + '.' + pick(MIX, 6) + '.' + pick(MIX, 38), 'twilio-key': () => 'twilio S' + 'K' + pick(HEX, 32),
  'mailgun-key': () => 'mailgun ke' + 'y-' + pick(HEX, 32), 'mailchimp-key': () => pick(HEX, 32) + '-u' + 's12', 'resend-key': () => 'r' + 'e_' + pick(MIX, 8) + '_' + pick(MIX, 24), 'hubspot-token': () => 'pat' + '-na1-' + [8, 4, 4, 4, 12].map((n) => pick(HEX, n)).join('-'),
  'linear-key': () => 'lin' + '_api_' + pick(MIX, 40), 'figma-token': () => 'fi' + 'gd_' + pick(MIX, 40), 'postman-key': () => 'PM' + 'AK-' + pick(HEX, 24) + '-' + pick(HEX, 34), 'grafana-token': () => 'gl' + 'sa_' + pick(MIX, 32) + '_' + pick(HEX, 8),
  'newrelic-key': () => 'NR' + 'AK-' + pick('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 27), 'sentry-token': () => 'sntr' + 'yu_' + pick(HEX, 64), 'mapbox-token': () => 'sk.ey' + 'J' + pick(MIX, 80) + '.' + pick(MIX, 22),
};

test('every provider key is found by the scan and masked by the redactor', () => {
  for (const [i, k] of PROVIDER_KEYS.entries()) {
    assert.ok(SAMPLE[k.id], `no sample for ${k.id}`);
    const value = SAMPLE[k.id]();
    const secret = value.split(' ').pop();
    const line = `# ${value}`;
    const hits = scanText('notes.txt', `${line}\n`, null);
    assert.ok(hits.some((f) => f.ruleId === `NMS-SEC-${101 + i}`), `${k.id}: ${hits.map((h) => h.ruleId)}`);
    assert.ok(!redact(line).includes(secret), `${k.id} is not masked`);
    assert.ok(hits.every((h) => !h.snippet.includes(secret)), `${k.id} leaks into the snippet`);
  }
});

test('provider formats ignore placeholders, hashes and ordinary identifiers', () => {
  const lines = ['gl' + 'pat-xxxxxxxxxxxxxxxxxxxx', 'sha256:' + pick(HEX, 64), 'integrity sha512-' + pick(MIX, 86) + '==', 'const re_' + 'compiled_pattern_for_matching = 1', 'commit ' + pick(HEX, 40), 'sk_' + 'button_primary', 'class="pat-list__item"', `SK${pick(HEX, 32)}`, 'https://example.com/' + pick(MIX, 60)];
  for (const l of lines) assert.deepEqual(scanText('a.txt', `${l}\n`, null).map((f) => f.ruleId), [], l);
});

test('SARIF carries the path of the data and always a valid line', () => {
  const s = toSarif({ findings: [{ id: 'x', ruleId: 'NMS-FLOW-001', title: 't', severity: 'high', file: 'a.js', line: 0, status: 'unverified', trace: [{ file: 'a.js', line: 1, code: 'x' }, { file: 'b.js', line: 2, code: 'y' }] }] });
  const r = s.runs[0].results[0];
  assert.equal(r.locations[0].physicalLocation.region.startLine, 1);
  assert.equal(r.codeFlows[0].threadFlows[0].locations.length, 2);
});

test('a hole that crosses files shows up in a diff scan of either file', async () => {
  const { git } = await import('./helpers/util.js');
  const dir = tmpdir();
  fs.writeFileSync(path.join(dir, 'route.js'), "import { find } from './db.js';\napp.get('/', (req, res) => {\n  const n = req.query.n;\n  find(String(n));\n});\n");
  fs.writeFileSync(path.join(dir, 'db.js'), 'export function find(n) {\n  return pool.query("SELECT 1 WHERE a = $1", [n]);\n}\n');
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'config', 'user.email', 't@example.invalid');
  git(dir, 'config', 'user.name', 't');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'a');
  git(dir, 'checkout', '-qb', 'b');
  fs.writeFileSync(path.join(dir, 'db.js'), 'export function find(n) {\n  const q = "SELECT 1 WHERE a = \'" + n + "\'";\n  return pool.query(q);\n}\n');
  git(dir, 'commit', '-qam', 'b');
  const r = await cliAsync(['scan', dir, '--diff', 'main', '--no-verify', '--format', 'json', '--fail-on', 'none']);
  const f = JSON.parse(r.stdout).findings;
  assert.deepEqual(f.map((x) => `${x.ruleId}@${x.file}:${x.line}`), ['NMS-FLOW-001@db.js:3']);
  assert.equal(f[0].trace[0].file, 'route.js');
});

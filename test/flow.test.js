import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeFile, connect } from '../src/scan/flow.js';
import { langOf } from '../src/util/fs.js';

const flows = (files) => connect(Object.entries(files).map(([rel, text]) => analyzeFile(rel, text, langOf(rel))));
const kinds = (files) => flows(files).map((h) => `${h.kind}@${h.file}:${h.line}`).sort();

// [name, files, expected]
const FOUND = [
  ['a variable between the request and the query', { 'a.js': "app.get('/u', async (req, res) => {\n  const id = req.query.id;\n  const sql = `SELECT * FROM users WHERE id = ${id}`;\n  const rows = await db.query(sql);\n  res.json(rows);\n});\n" }, ['sql@a.js:4']],
  ['destructuring and string building', { 'a.ts': "import { exec } from 'child_process';\nexport async function POST(request: Request) {\n  const { host, port } = await request.json();\n  let cmd = 'nc -z ' + host;\n  cmd += ' ' + port;\n  exec(cmd, (e) => {});\n}\n" }, ['command@a.ts:6']],
  ['a helper in the same file', { 'a.js': "const cp = require('child_process');\nfunction ping(host) {\n  return cp.execSync(`ping -c1 ${host}`);\n}\nrouter.get('/p', (req, res) => {\n  res.json(ping(req.query.host));\n});\n" }, ['command@a.js:3']],
  ['a helper in another file', { 'src/routes/user.js': "import { findByName } from '../db/users.js';\nrouter.get('/', async (req, res) => {\n  const name = req.query.name;\n  res.json(await findByName(name));\n});\n", 'src/db/users.js': "export async function findByName(name) {\n  return pool.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n}\n" }, ['sql@src/db/users.js:2']],
  ['a helper of a helper, through require', { 'r.js': "const files = require('./files');\napp.get('/f', (req, res) => {\n  res.send(files.load(req.params.name));\n});\n", 'files.js': "const fs = require('fs');\nfunction raw(p) {\n  return fs.readFileSync(p);\n}\nfunction load(name) {\n  const p = './data/' + name;\n  return raw(p);\n}\nmodule.exports = { load };\n" }, ['path@files.js:3']],
  ['the address of a server request', { 'a.js': "app.post('/hook', async (req, res) => {\n  const { url } = req.body;\n  const r = await fetch(url);\n  res.json(await r.json());\n});\n" }, ['ssrf@a.js:3']],
  ['an open redirect', { 'a.js': "app.get('/go', (req, res) => {\n  const next = req.query.next || '/';\n  return res.redirect(next);\n});\n" }, ['redirect@a.js:3']],
  ['HTML built in steps', { 'a.js': "app.get('/hi', (req, res) => {\n  const name = req.query.name;\n  const page = `<h1>Hello ${name}</h1>`;\n  res.send(page);\n});\n" }, ['html@a.js:4']],
  ['a statement over several lines', { 'a.js': "app.get('/u', async (req, res) => {\n  const sort = req.query.sort;\n  const rows = await db.query(\n    `SELECT id, name\n     FROM users\n     ORDER BY ${sort}`,\n    [],\n  );\n});\n" }, ['sql@a.js:3']],
  ['Next.js search params', { 'app/api/x/route.ts': "export async function GET(req: NextRequest) {\n  const file = req.nextUrl.searchParams.get('file');\n  const text = await readFile(`./docs/${file}`, 'utf8');\n  return new Response(text);\n}\n" }, ['path@app/api/x/route.ts:3']],
  ['Flask with an f-string', { 'a.py': "@app.route('/u')\ndef user():\n    uid = request.args.get('id')\n    q = f\"SELECT * FROM users WHERE id = {uid}\"\n    cur.execute(q)\n" }, ['sql@a.py:5']],
  ['FastAPI path parameters', { 'a.py': "@router.get('/files/{name}')\nasync def get_file(name: str, db=Depends(get_db)):\n    return FileResponse(os.path.join('/srv', name))\n" }, ['path@a.py:3']],
  ['a Python helper in another module', { 'app/views.py': "from .shell import run_tool\n\ndef view(request):\n    target = request.GET['target']\n    run_tool(target)\n", 'app/shell.py': "import subprocess\n\ndef run_tool(target):\n    subprocess.run('scan ' + target, shell=True)\n" }, ['command@app/shell.py:4']],
  ['PHP in two steps', { 'a.php': "<?php\n$id = $_GET['id'];\n$sql = \"SELECT * FROM posts WHERE id = $id\";\n$r = mysqli_query($db, $sql);\n" }, ['sql@a.php:4']],
  ['PHP output', { 'a.php': "<?php\n$q = $_GET['q'];\necho \"<p>Results for $q</p>\";\n" }, ['html@a.php:3']],
  ['Go with Sprintf', { 'a.go': "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"name\")\n\tq := fmt.Sprintf(\"SELECT id FROM t WHERE name = '%s'\", name)\n\trows, err := db.Query(q)\n}\n" }, ['sql@a.go:6']],
  ['cleaning that does not fit the sink', { 'a.js': "const { exec } = require('child_process');\napp.get('/x', (req, res) => {\n  const h = escapeHtml(req.query.h);\n  exec(`host ${h}`);\n});\n" }, ['command@a.js:4']],
  ['a check on a different variable', { 'a.js': "app.get('/x', (req, res) => {\n  const f = req.query.f;\n  const kind = req.query.kind;\n  if (!KINDS.includes(kind)) return res.sendStatus(400);\n  res.sendFile('/srv/' + f);\n});\n" }, ['path@a.js:5']],
];

const QUIET = [
  ['bound parameters', { 'a.js': "app.get('/u', async (req, res) => {\n  const id = req.query.id;\n  const rows = await db.query('SELECT * FROM users WHERE id = $1', [id]);\n  res.json(rows);\n});\n" }],
  ['a tagged template', { 'a.js': "app.get('/u', async (req, res) => {\n  const rows = await sql`SELECT * FROM users WHERE id = ${req.query.id}`;\n  res.json(rows);\n});\n" }],
  ['a number', { 'a.js': "app.get('/u', async (req, res) => {\n  const id = Number(req.query.id);\n  const rows = await db.query(`SELECT * FROM users WHERE id = ${id}`);\n});\n" }],
  ['an allowlist check first', { 'a.js': "const SORT = ['name', 'date'];\napp.get('/u', async (req, res) => {\n  const sort = req.query.sort;\n  if (!SORT.includes(sort)) return res.status(400).end();\n  const rows = await db.query(`SELECT * FROM users ORDER BY ${sort}`);\n});\n" }],
  ['a lookup in a fixed table', { 'a.js': "app.get('/u', async (req, res) => {\n  const col = COLUMNS[req.query.sort];\n  const rows = await db.query(`SELECT * FROM users ORDER BY ${col}`);\n});\n" }],
  ['a containment check on the path', { 'a.js': "app.get('/f', (req, res) => {\n  const full = path.resolve(BASE, req.query.name);\n  if (!full.startsWith(BASE + path.sep)) return res.sendStatus(403);\n  res.sendFile(full);\n});\n" }],
  ['a fixed host', { 'a.js': "app.get('/x', async (req, res) => {\n  const id = req.query.id;\n  const r = await fetch(`https://api.example.com/items/${id}`);\n  const url = 'https://api.example.com/v2/' + id;\n  await fetch(url);\n});\n" }],
  ['a stored value found by the key', { 'a.js': "app.get('/x', async (req, res) => {\n  const user = await User.findOne({ id: req.params.id });\n  await fetch(user.webhook);\n  res.sendFile(user.avatarPath);\n});\n" }],
  ['escaping that fits the sink', { 'a.js': "app.get('/hi', (req, res) => {\n  const name = escapeHtml(req.query.name);\n  res.send(`<h1>Hello ${name}</h1>`);\n});\n" }],
  ['an argument array without a shell', { 'a.js': "const { execFile } = require('child_process');\napp.get('/x', (req, res) => {\n  execFile('ping', ['-c1', req.query.host], cb);\n});\n" }],
  ['cache and map lookups', { 'a.js': "app.get('/x', (req, res) => {\n  const key = req.query.key;\n  const a = cache.get(key);\n  const b = seen.get(`k:${key}`);\n  res.json(a || b);\n});\n" }],
  ['a browser file', { 'a.tsx': "'use client'\nexport default function P() {\n  const params = useSearchParams();\n  const id = searchParams.get('id');\n  fetch(id);\n}\n" }],
  ['a helper called with a constant', { 'a.js': "const cp = require('child_process');\nfunction run(cmd) {\n  return cp.execSync(cmd);\n}\nrun('git status');\n" }],
  ['one function\'s variable is not another\'s', { 'a.js': "app.get('/a', (req, res) => {\n  const name = req.query.name;\n  res.json({ name });\n});\nfunction boot() {\n  const name = 'main';\n  return fs.readFileSync(name);\n}\n" }],
  ['bound parameters in Python', { 'a.py': "def user(request):\n    uid = request.GET['id']\n    cur.execute('SELECT * FROM users WHERE id = %s', [uid])\n" }],
  ['typed FastAPI parameters', { 'a.py': "@router.get('/i/{item_id}')\ndef item(item_id: int):\n    db.execute(f'SELECT * FROM items WHERE id = {item_id}')\n" }],
  ['a Python allowlist', { 'a.py': "def v(request):\n    f = request.GET['f']\n    if f not in ALLOWED:\n        raise Http404\n    return open('/srv/' + f)\n" }],
  ['subprocess without a shell', { 'a.py': "def v(request):\n    subprocess.run(['ping', request.GET['h']])\n" }],
  ['PHP escaping', { 'a.php': "<?php\n$q = htmlspecialchars($_GET['q']);\necho \"<p>$q</p>\";\n$id = (int) $_GET['id'];\n$r = mysqli_query($db, \"SELECT * FROM p WHERE id = $id\");\n" }],
  ['Go bound parameters', { 'a.go': "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue(\"name\")\n\trows, err := db.Query(\"SELECT id FROM t WHERE name = $1\", name)\n}\n" }],
  ['request input in a comment', { 'a.js': "// const id = req.query.id; db.query(`SELECT ${id} FROM t`)\n/*\n eval(req.body.code)\n*/\nconst x = 1;\n" }],
];

for (const [name, files, want] of FOUND) test(`flow found: ${name}`, () => assert.deepEqual(kinds(files), want));
for (const [name, files] of QUIET) test(`flow quiet: ${name}`, () => assert.deepEqual(kinds(files), []));

test('a flow lists every step from the request to the call', () => {
  const [h] = flows(FOUND.find((x) => x[0] === 'a helper in another file')[1]);
  assert.equal(h.source, 'req.query');
  assert.deepEqual(h.steps, [{ file: 'src/routes/user.js', line: 3 }, { file: 'src/routes/user.js', line: 4 }, { file: 'src/db/users.js', line: 1 }, { file: 'src/db/users.js', line: 2 }]);
});

test('hostile input does not stall the tracker', () => {
  for (const bad of ['('.repeat(3999), `const a = ${'`${'.repeat(900)}`, 'a.b'.repeat(1300), `x = ${'"\\'.repeat(1900)}`, `${' '.repeat(3990)}=`, `if (${'a.includes('.repeat(350)}`, `const { ${'a: b, '.repeat(600)} } = req.body`, `function f(${'(a, '.repeat(900)}`]) {
    for (const lang of ['js', 'py', 'php', 'go']) {
      const t = Date.now();
      connect([analyzeFile(`a.${lang}`, `${bad}\n`.repeat(40), lang)]);
      assert.ok(Date.now() - t < 3000, `${lang}: ${bad.slice(0, 20)} took ${Date.now() - t} ms`);
    }
  }
});

// Follows request input from where it enters to where it does damage, across variables, helper functions and files.
//
// This is a light analysis on purpose: no parser, no dependencies, milliseconds per file. It reads statements in
// order, keeps the set of variables that hold outside data for the current function, and records what each function
// does with its parameters so a call from another file can be connected. It forgets a variable when it is checked
// against a list or pattern, converted to a number or cleaned for the sink in question. What it cannot follow
// (callbacks stored in objects, dynamic dispatch, frameworks that inject arguments) stays with the line patterns
// and the model review.
import FLOW_RULES from './rules/flows.js';

const MAX_LINE = 4000;
const MAX_STATEMENT = 30;
const FAMILY = { js: 'js', ts: 'js', py: 'py', php: 'php', go: 'go' };
export const followsFlow = (lang) => !!FAMILY[lang];
export const RULE_BY_KIND = new Map(FLOW_RULES.map((r) => [r.kind, r]));

const SOURCES = {
  js: [
    /\b(?:searchParams|formData)\s*\.\s*(?:get|getAll)\s*\(/,
    /\b(?:req|request|ctx\.req|ctx\.request|c\.req|event\.request)\s*\??\.\s*(?:query|params|body|headers|cookies|files?|url|originalUrl|hostname)\b(?!\s*=[^=])/,
    /\bctx\s*\.\s*(?:query|params)\b/,
    /\bawait\s+(?:req|request|c\.req|event\.request)\s*\.\s*(?:json|text|formData|parseBody)\s*\(/,
    /\bc\.req\s*\.\s*(?:query|param|header|valid)\s*\(/,
    /\bevent\s*\.\s*(?:queryStringParameters|pathParameters|body|multiValueQueryStringParameters)\b/,
    /\b(?:readBody|getQuery|getRouterParams?|getHeader)\s*\(\s*event\b/,
  ],
  py: [
    /\brequest\s*\.\s*(?:args|form|values|json|data|files|headers|cookies|GET|POST|FILES|META|query_params|path_params|query_string|body|matchdict|params)\b/,
    /\brequest\s*\.\s*(?:get_json|get_data|json|form|body)\s*\(/,
    /\bawait\s+request\s*\.\s*post\s*\(|\brequest\s*\.\s*(?:match_info|rel_url\.query)\b/,
    /\bself\s*\.\s*(?:get_argument|get_query_argument|get_body_argument)\s*\(/,
  ],
  php: [/\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_FILES\b(?!\s*\[[^\]]*\]\s*\[\s*['"]?\s*(?:tmp_name|error|size|""))/, /\$request\s*->\s*(?:input|get|query|post|all|header|cookie|file|getContent|route)\b/, /\$_SERVER\s*\[\s*['"](?:HTTP_|QUERY_STRING|REQUEST_URI|PHP_SELF)/],
  go: [/\b(?:r|req|request)\s*\.\s*(?:URL\.Query\(\)|FormValue\(|PostFormValue\(|PathValue\(|Header\.Get\()/, /\bmux\.Vars\(/, /\b(?:c|ctx)\s*\.\s*(?:Query|Param|Params|PostForm|DefaultQuery|FormValue|QueryParam|GetHeader)\(/, /\bchi\.URLParam\(/],
};

const SQL_WORD = /\b(?:SELECT\s|INSERT\s+INTO|UPDATE\s+[\w"`.[\]]+\s+SET|DELETE\s+FROM|WHERE\s|ORDER\s+BY|FROM\s+[\w"`[]|JOIN\s|DROP\s|ALTER\s|VALUES\s*\()/i;
const HTML_WORD = /<\/?[a-z][\w-]*[\s>/]/i;

// kind, call, which arguments matter, and an extra condition on the statement.
const JS_FS = String.raw`(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|readdir|readdirSync|sendFile|download)`;
const SINKS = {
  js: [
    { kind: 'sql', re: /\.\s*(?:query|execute|raw|exec|all|get|run|prepare|each)\s*\(/g, args: [0], sql: true },
    { kind: 'sql', re: /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(|\bsql\.(?:unsafe|raw)\s*\(/g, args: [0] },
    { kind: 'command', re: /(?<![\w$.])(?:(?:child_process|cp|shell|shelljs)\s*\.\s*)?(?:exec|execSync)\s*\(|\bexecaCommand(?:Sync)?\s*\(/g, args: [0], file: /child_process|execa|shelljs/ },
    { kind: 'command', re: /(?<![\w$])(?:spawn|spawnSync|execFile|execFileSync|execa)\s*\(/g, args: [0, 1], when: /shell\s*:\s*(?:true|['"])|['"](?:ba|z)?sh['"]\s*,\s*\[\s*['"]-c/ },
    { kind: 'code', re: /(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runIn\w+|Script|compileFunction)\s*\(/g, args: [0, 1, 2] },
    { kind: 'path', re: new RegExp(String.raw`(?<![\w$])${JS_FS}\s*\(`, 'g'), args: [0], server: true, not: /\broot\s*:/ },
    { kind: 'ssrf', re: /(?<![\w$.])(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|head|request))?|got(?:\.\w+)?|needle(?:\.\w+)?|undici\.(?:fetch|request)|https?\.(?:get|request)|superagent\.\w+|ky(?:\.\w+)?)\s*\(/g, args: [0], server: true, leads: true },
    { kind: 'redirect', re: /\b(?:res|reply|response|Response|NextResponse|ctx|c)\s*\.\s*redirect\s*\(|(?<![\w$.])redirect\s*\(/g, args: [0, 1], leads: true },
    { kind: 'html', re: /\b(?:res|reply|response)\s*\.\s*(?:send|write|end)\s*\(/g, args: [0], html: true },
    { kind: 'html', re: /\bdocument\.write(?:ln)?\s*\(|\.\s*insertAdjacentHTML\s*\(/g, args: [0, 1] },
    { kind: 'html', assign: /\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)/g },
    { kind: 'template', re: /\b(?:ejs|pug|nunjucks|Handlebars|handlebars|_|lodash|doT|Mustache)\s*\.\s*(?:render|renderString|compile|template)\s*\(/g, args: [0] },
    { kind: 'deserialize', re: /(?<![\w$])unserialize\s*\(/g, args: [0] },
  ],
  py: [
    { kind: 'sql', re: /\.\s*(?:execute|executemany|executescript|raw|extra|read_sql|read_sql_query)\s*\(|(?<![\w.])text\s*\(/g, args: [0], sql: true },
    { kind: 'command', re: /\bos\s*\.\s*(?:system|popen)\s*\(|\bsubprocess\.getoutput\s*\(|\bcommands\.getoutput\s*\(/g, args: [0] },
    { kind: 'command', re: /\bsubprocess\s*\.\s*(?:run|call|check_call|check_output|Popen)\s*\(|\basyncio\.create_subprocess_shell\s*\(/g, args: [0], when: /shell\s*=\s*True|create_subprocess_shell|\[\s*['"](?:ba|z)?sh['"]\s*,\s*['"]-c/ },
    { kind: 'code', re: /(?<![\w.])(?:eval|exec|compile)\s*\(|\bimportlib\.import_module\s*\(|(?<![\w.])__import__\s*\(/g, args: [0] },
    { kind: 'path', re: /(?<![\w.])(?:open|send_file|FileResponse)\s*\(|\bos\s*\.\s*(?:remove|unlink|rmdir|listdir|rename|startfile)\s*\(|\bshutil\s*\.\s*\w+\s*\(|\baiofiles\.open\s*\(/g, args: [0] },
    { kind: 'ssrf', re: /\b(?:requests|httpx|client|session|http)\s*\.\s*(?:get|post|put|patch|delete|head|request|stream)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(/g, args: [0, 1], leads: true, file: /requests|httpx|aiohttp|urllib/ },
    { kind: 'redirect', re: /(?<![\w.])(?:redirect|HttpResponseRedirect|RedirectResponse)\s*\(/g, args: [0], leads: true },
    { kind: 'html', re: /(?<![\w.])(?:HttpResponse|HTMLResponse|Markup|make_response|mark_safe)\s*\(/g, args: [0], html: true },
    { kind: 'template', re: /\brender_template_string\s*\(|(?<![\w.])Template\s*\(|\.\s*from_string\s*\(/g, args: [0] },
    { kind: 'deserialize', re: /\b(?:pickle|cPickle|dill|marshal|jsonpickle)\s*\.\s*(?:loads?|decode)\s*\(|\byaml\s*\.\s*(?:load|unsafe_load|full_load)\s*\(/g, args: [0], not: /Safe\w*Loader/ },
  ],
  php: [
    { kind: 'sql', re: /\bmysqli_query\s*\(|\bpg_query\s*\(|->\s*(?:query|exec|prepare|select|statement|whereRaw|selectRaw|orderByRaw)\s*\(|\bDB::(?:select|statement|raw|unprepared)\s*\(/g, args: [0, 1], sql: true },
    { kind: 'command', re: /(?<![\w>:$])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(/g, args: [0] },
    { kind: 'code', re: /(?<![\w>:$])(?:eval|assert|create_function)\s*\(/g, args: [0, 1] },
    { kind: 'path', re: /(?<![\w>:$])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename|move_uploaded_file)\s*\(/g, args: [0, 1] },
    { kind: 'path', stmt: /^\s*(?:include|include_once|require|require_once)\b/ },
    { kind: 'ssrf', re: /\bcurl_init\s*\(|(?:Http::|Guzzle\w*->)(?:get|post|request)\s*\(/g, args: [0, 1], leads: true },
    { kind: 'redirect', re: /(?<![\w>:$])(?:redirect)\s*\(|->\s*redirect\s*\(/g, args: [0], leads: true },
    { kind: 'redirect', re: /(?<![\w>:$])header\s*\(/g, args: [0], when: /['"]Location:/i },
    { kind: 'html', stmt: /^\s*(?:echo|print)\b/ },
    { kind: 'deserialize', re: /(?<![\w>:$])unserialize\s*\(/g, args: [0], not: /allowed_classes['"]\s*=>\s*false/ },
  ],
  go: [
    { kind: 'sql', re: /\.\s*(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw)\s*\(/g, args: [0, 1], sql: true },
    { kind: 'command', re: /\bexec\.Command(?:Context)?\s*\(/g, args: [0, 1, 2, 3], when: /"(?:\/bin\/)?(?:ba|z)?sh"\s*,\s*"-c"|"cmd"\s*,\s*"\/c"/i },
    { kind: 'path', re: /\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll)\s*\(|\bioutil\.(?:ReadFile|WriteFile)\s*\(/g, args: [0] },
    { kind: 'path', re: /\bhttp\.ServeFile\s*\(/g, args: [2] },
    { kind: 'ssrf', re: /\bhttp\.(?:Get|Post|Head|PostForm)\s*\(/g, args: [0], leads: true },
    { kind: 'ssrf', re: /\bhttp\.NewRequest\s*\(/g, args: [1], leads: true },
    { kind: 'redirect', re: /\bhttp\.Redirect\s*\(/g, args: [2], leads: true },
    { kind: 'html', re: /\bfmt\.Fprintf?\s*\(\s*w\b|\btemplate\.HTML\s*\(/g, args: [0, 1, 2, 3], html: true },
  ],
};

// Converting to one of these leaves nothing an attacker can use.
const NEUTRAL = /^\s*(?:await\s+)?[!(]*\s*(?:(?:Number|parseInt|parseFloat|BigInt|Boolean|Math\.\w+|int|float|bool|len|uuid\.UUID|UUID|datetime\.\w+|Decimal|ObjectId|hash|intval|floatval|boolval|count|strlen|md5|sha1|strconv\.\w+|uuid\.Parse|\w*\.?(?:createHash|fileType\w*|hashlib\.\w+|randomUUID|bcrypt\.\w+|argon2\.\w+|jwt\.(?:verify|decode)))\s*\(|\(\s*int\s*\)|typeof\b|new\s+Date\b)/;
const COMPARE = /(?<![=!<>])(?:===?|!==?|>=|<=)(?!=)|\bis\s+(?:not\s+)?None\b|\binstanceof\b/;
// Cleaning that is right for one kind of sink only.
const CLEANERS = [
  [/escapeshellarg|escapeshellcmd|shlex\.quote|shellescape|shell-quote|shellQuote/i, ['command']],
  [/\bbasename\s*\(|secure_filename|filepath\.Base|sanitize_?-?filename|os\.path\.basename|Path\([^)]*\)\.name/i, ['path']],
  [/escape_?html|html\.escape|DOMPurify|sanitize_?html|htmlspecialchars|htmlentities|\bhe\.(?:encode|escape)|bleach\.clean|nh3\.clean|strip_tags|esc_(?:html|attr|url|js)|xss\s*\(|markupsafe\.escape|template\.HTMLEscapeString|(?<![\w.])escape\s*\(|sanitize\w*\s*\(/i, ['html']],
  [/encodeURIComponent|urllib\.parse\.quote|quote_plus|urlencode|url\.(?:Query|Path)Escape/, ['html', 'path', 'ssrf', 'redirect', 'command']],
  [/escapeId(?:entifier)?|mysql2?\.(?:escape|format)|quote_ident|sqlstring|pg-?format|real_escape_string|escapeLiteral|quoteIdentifier|sql\.Identifier/i, ['sql']],
  [/safe_?join|safePath|resolveSafe|url_has_allowed_host_and_scheme|is_safe_url|isSafeRedirect|validateRedirect/i, ['path', 'redirect']],
];
// Looking something up returns stored data, not the key.
const LOOKUP = /(?:(?:\.|->|::)\s*(?:get|Get|[gG]et\w*By\w*|load\w*By\w*|lookup\w*|query|execute|find\w*|findUnique|first|select|from|where|insert|update|delete|save|create|count|aggregate|fetch\w*|filter|filter_by|get_or_404|scalar\w*|all|exists|has|includes|indexOf|test|QueryRow|Query|Exec)|\b(?:fetch|axios(?:\.\w+)?|got|requests\.\w+|httpx\.\w+|open|readFile(?:Sync)?|existsSync|isset|empty|in_array|array_key_exists))\s*\(/;
// `isValid(x) ? x : fallback` has already made the choice.
const CHECKED = /(?:\.\s*(?:includes|has|test)|\b\w*(?:[vV]alid|[aA]llow|[sS]afe)\w*)\s*\([^()]*\)\s*(?:\?|&&)|\bif\s+\w+\s+in\s+\w+\s+else\b/;
const CLIENT = /^\s*['"]use client['"]|\bdocument\.(?:getElementById|querySelector|createElement|body|addEventListener)|\bwindow\.(?:location|addEventListener)|\buse(?:State|Effect|Ref)\s*\(/m;

const FUNCTION = {
  js: [
    /(?:^|[\s(=,:])(?:async\s+)?function\s*\*?\s*([\w$]*)\s*(?:<[^>()]*>)?\(/,
    /(?:const|let|var)\s+([\w$]+)\s*(?::[^=]{0,120})?=\s*(?:async\s*)?(?:<[^>()]*>\s*)?\((?=(?:[^()]|\([^()]*\))*\)\s*(?::[^={]{0,120})?=>)/,
    /(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s+)?(?=[\w$]+\s*=>)/,
    /^\s*(?:export\s+)?(?:public\s+|private\s+|protected\s+|static\s+|async\s+|override\s+)*(?!if\b|for\b|while\b|switch\b|catch\b|return\b|function\b|await\b|new\b|with\b)([\w$]+)\s*(?:<[^>()]*>)?\((?=(?:[^()]|\([^()]*\))*\)\s*(?::[^={]{0,160})?\{\s*$)/,
  ],
  py: [/^\s*(?:async\s+)?def\s+(\w+)\s*\(/],
  php: [/\bfunction\s*&?\s*(\w*)\s*\(/],
  go: [/^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(/, /\bfunc\s*()\(/],
};
const ANON_JS = /(?:async\s*)?(?:\(((?:[^()]|\([^()]*\))*)\)|([\w$]+))\s*(?::\s*[\w<>[\], |.]+)?\s*=>\s*\{?\s*$/;

// ---------- text helpers ----------

/** Code without the words inside strings. Interpolated values stay, because they are part of the result. */
function bare(expr, fam) {
  let out = '';
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i];
    const quote = c === '"' || c === "'" || c === '`';
    if (!quote) {
      out += c;
      continue;
    }
    const triple = fam === 'py' && expr.startsWith(c.repeat(3), i);
    const close = triple ? c.repeat(3) : c;
    const fstring = fam === 'py' && /(?:^|[^\w])(?:[rRbBuU]?[fF][rRbB]?)$/.test(expr.slice(Math.max(0, i - 3), i));
    const live = (fam === 'js' && c === '`') || fstring || (fam === 'php' && c === '"');
    out += ' ""';
    i += close.length;
    while (i < expr.length && !expr.startsWith(close, i)) {
      if (expr[i] === '\\') i += 2;
      else if (live && ((fam === 'js' && expr[i] === '$' && expr[i + 1] === '{') || (fam !== 'js' && expr[i] === '{' && expr[i + 1] !== '{'))) {
        const start = fam === 'js' ? i + 2 : i + 1;
        let depth = 1;
        let j = start;
        while (j < expr.length && depth) {
          if (expr[j] === '{') depth++;
          else if (expr[j] === '}') depth--;
          j++;
        }
        out += ` + (${bare(expr.slice(start, j - 1), fam)}) `;
        i = j;
      } else if (live && fam === 'php' && expr[i] === '$' && /[A-Za-z_]/.test(expr[i + 1] || '')) {
        const m = expr.slice(i).match(/^\$\w+(?:\[[^\]]*\]|->\w+)?/);
        out += ` + ${m[0]} `;
        i += m[0].length;
      } else i++;
    }
    i += close.length - 1;
  }
  return out;
}

function closeParen(s, open) {
  let depth = 0;
  let q = null;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(' || c === '[' || c === '{') depth++;
    else if ((c === ')' || c === ']' || c === '}') && --depth === 0) return i;
  }
  return -1;
}

export function splitArgs(s) {
  const out = [];
  let depth = 0;
  let q = null;
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '\\') cur += s[i++];
      else if (c === q) q = null;
    } else if (c === '"' || c === "'" || c === '`') q = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += s[i] ?? '';
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

const REGEX_LITERAL = /((?:[=(,:;!&|?[{}]|\breturn|^)\s*)\/(?![/*\s])(?:[^/\\\n[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+\/([dgimsuvy]*)(?=\s*[.,;)\]}:]|\s*$)/g;

function stripComments(lines, fam) {
  let block = false;
  let doc = null;
  return lines.map((raw) => {
    if (raw.length > MAX_LINE) return '';
    let l = raw;
    if (fam === 'py') {
      if (doc) {
        if (l.includes(doc)) doc = null;
        return '';
      }
      const d = l.match(/^\s*[rRuU]?("""|''')/);
      if (d) {
        if (!l.slice(l.indexOf(d[1]) + 3).includes(d[1])) doc = d[1];
        return '';
      }
      return /^\s*#/.test(l) ? '' : l;
    }
    if (fam === 'js') l = l.replace(REGEX_LITERAL, '$1/x/$2');
    if (block) {
      const end = l.indexOf('*/');
      if (end < 0) return '';
      block = false;
      l = l.slice(end + 2);
    }
    l = l.replace(/\/\*.*?\*\//g, ' ');
    const start = l.search(/(?:^|[\s;{}(),])\/\*/);
    if (start >= 0) {
      block = true;
      l = l.slice(0, start + 1);
    }
    return l.replace(/(^|[\s;{}),])\/\/.*$/, '$1').replace(fam === 'php' ? /^\s*#.*$/ : /$^/, '');
  });
}

// ---------- one file ----------
export function analyzeFile(rel, text, lang) {
  const fam = FAMILY[lang];
  const res = { rel, hits: [], calls: [], fns: new Map(), imports: new Map(), lines: text.split(/\r?\n/) };
  if (!fam) return res;
  const lines = stripComments(res.lines, fam);
  const isClient = fam === 'js' && CLIENT.test(text);
  readImports(lines, fam, res.imports);
  const sources = SOURCES[fam];
  // Nothing enters here and nothing dangerous happens here: skip the work.
  const sinks = SINKS[fam].filter((s) => (!s.file || s.file.test(text)) && !(s.server && isClient));

  const frames = [{ vars: new Map(), depth: -1, indent: -1, fn: null }];
  const top = () => frames[frames.length - 1];
  const find = (name) => {
    for (let i = frames.length - 1; i >= 0; i--) if (frames[i].vars.has(name)) return frames[i].vars.get(name);
    return null;
  };
  let depth = 0;
  let route = false;

  /** What outside data an expression carries: { origins, steps, safe } or null. */
  const taintOf = (expr, { raw = expr } = {}) => {
    let b = bare(expr, fam);
    if (NEUTRAL.test(b)) return null;
    if (COMPARE.test(b) && !/\?|\bif\b|=>/.test(b)) return null;
    if (/\.\s*(?:length|size)\s*$/.test(b) || CHECKED.test(b)) return null;
    // `TABLE[name]` gives a stored value; only an index into tainted data is tainted.
    b = b.replace(/\b([A-Z][A-Z0-9_]+)\s*\[[^\]]*\]/g, '$1');
    // `User.findOne({ id: req.params.id })` returns a stored record: what is inside the call does not come out of it.
    const look = b.match(LOOKUP);
    let source = sources.find((re) => re.test(b));
    if (look && !(source && b.match(source).index <= look.index)) {
      b = b.slice(0, look.index);
      source = null;
    }
    let found = null;
    if (source) found = { origins: [{ source: b.match(source)[0].replace(/\s+/g, '').replace(/\($/, '()') }], steps: [], safe: new Set() };
    else {
      const names = fam === 'php' ? b.matchAll(/\$(\w+)/g) : b.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)(?!\s*:(?!:)(?=[^?]*$))/g);
      for (const m of names) {
        const t = find(m[1]);
        if (!t) continue;
        if (!found || (!found.origins.some((o) => o.source) && t.origins.some((o) => o.source))) found = { origins: t.origins, steps: t.steps, safe: new Set(t.safe), sql: t.sql, html: t.html, fixedStart: t.fixedStart, via: m[1] };
      }
    }
    if (!found) return null;
    // The request's own address: its host is this server.
    if (source && /^(?:req|request)\.(?:url|originalUrl)$/.test(found.origins[0].source)) found.safe.add('ssrf').add('redirect');
    for (const [re, kinds] of CLEANERS) if (re.test(raw)) for (const k of kinds) found.safe.add(k);
    return found;
  };

  /** True when outside data sits at the start of the text, where it decides the host. */
  const leads = (expr, t, depthLeft = 4) => {
    const e = expr.trim().replace(/^(?:await\s+|new\s+URL\s*\(\s*|(?:String|str|decodeURIComponent|decodeURI|unquote)\s*\(\s*)+/, '');
    if (!depthLeft) return true;
    if (/^[rRbBfFuU]{0,2}["'`]/.test(e)) {
      const start = e.replace(/^[rRbBfFuU]{0,2}["'`]+/, '');
      const inner = (from) => {
        const piece = start.slice(from, start.indexOf('}'));
        const v = taintOf(piece);
        return !!v && leads(piece, v, depthLeft - 1);
      };
      if (fam === 'js' && e[0] === '`' && start.startsWith('${')) return inner(2);
      if (fam === 'py' && /^[rRbB]?[fF]/.test(e) && start.startsWith('{')) return inner(1);
      if (fam === 'php' && start.startsWith('$')) return true;
      return /^(?:https?:)?\/\/["'`]?\s*(?:\$?\{|["'`]\s*[+.]|\$)/.test(start) || /^(?:Location:\s*)["']?\s*(?:\.|\$|\{)/i.test(start);
    }
    if (/^fmt\.Sprintf\s*\(\s*"(?!%)/.test(e)) return /^fmt\.Sprintf\s*\(\s*"https?:\/\/%/.test(e);
    const first = e.split(/\s*\+\s*/)[0];
    if (/^[\w$]+\s*(?:\??\.)\s*pathname\b/.test(first)) return false;
    // A function that formats an address starts it with something of its own.
    const call = first.match(/^(?:[\w$]+\.)*([\w$]+)\s*\(([\s\S]*)$/);
    if (call && /^(?:format|build|make|create|compose|to|get)\w*|^(?:reverse|url_for|route|join)$|(?:Url|URL|Path|Link|Href|_url|_path)$/.test(call[1]) && !/^(?:get|getAll|toString|toLowerCase)$/.test(call[1])) return false;
    if (t.via && t.fixedStart && new RegExp(`^\\$?${t.via.replace(/\$/g, '\\$')}\\b`).test(first)) return false;
    return !!taintOf(first);
  };

  const record = (kind, t, line) => {
    if (t.safe.has(kind)) return;
    const real = t.origins.find((o) => o.source);
    const step = { file: rel, line };
    if (real) res.hits.push({ kind, line, source: real.source, steps: [...t.steps, step] });
    else for (const o of t.origins) o.fn.sinks.push({ kind, index: o.index, file: rel, line, steps: [...t.steps, step] });
  };

  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].trim()) continue;
    // Python: a line further left ends the function.
    if (fam === 'py') {
      const ind = lines[i].search(/\S/);
      while (frames.length > 1 && ind <= top().indent && !/^\s*[)\]}]/.test(lines[i])) frames.pop();
    }
    // Join a statement that runs over several lines.
    let stmt = lines[i];
    let j = i;
    while (j + 1 < lines.length && j - i < MAX_STATEMENT && stmt.length < MAX_LINE && continues(stmt, lines[j + 1], fam)) stmt += `\n${lines[++j]}`;
    const at = i + 1;
    const flat = stmt.replace(/\s*\n\s*/g, ' ');
    const code = bare(flat, fam);
    if (fam === 'py' && /^\s*@\w[\w.]*\.(?:get|post|put|patch|delete|route|api_route|websocket)\s*\(/.test(flat)) route = true;

    // ---------- functions ----------
    const def = functionAt(flat, fam);
    if (def) {
      const fn = { name: def.name, sinks: [], line: at };
      if (def.name && !res.fns.has(def.name)) res.fns.set(def.name, fn);
      const vars = new Map();
      def.params.forEach((p, index) => {
        for (const name of p.names) {
          if (route && !p.typed) vars.set(name, { origins: [{ source: `route parameter ${name}` }], steps: [{ file: rel, line: at }], safe: new Set() });
          else if (!route) vars.set(name, { origins: [{ fn, index }], steps: [{ file: rel, line: at }], safe: new Set() });
        }
      });
      route = false;
      const frame = { vars, depth, indent: fam === 'py' ? lines[i].search(/\S/) : -1, fn };
      // A one-line arrow function: look at its body with the parameters in scope, then leave.
      if (def.inline) {
        frames.push(frame);
        sinksIn(def.inline, at);
        frames.pop();
      } else frames.push(frame);
    } else if (!/^\s*@/.test(flat)) route = false;

    // Most statements mention neither request input nor a variable that holds it.
    const live = sources.some((re) => re.test(code)) || (def && def.inline !== undefined) || (code.match(/[\w$]+/g) || []).some((w) => find(fam === 'php' && w[0] === '$' ? w.slice(1) : w));

    // ---------- checks that clear a variable ----------
    if (live && /^\s*(?:\}\s*)?(?:else\s+)?(?:if|elif|unless|assert|guard|invariant)\b/.test(flat)) clearChecked(flat, find, fam);

    // ---------- sinks, then assignments ----------
    if (live) sinksIn(flat, at);
    if (!def || def.inline === undefined) assign(flat, at);

    // ---------- calls to functions we may know ----------
    if (live) for (const m of code.matchAll(/(?<![\w$])((?:[\w$]+\s*(?:\.|->|::)\s*)?[\w$]+)\s*\(/g)) {
      const callee = m[1].replace(/\s+/g, '');
      if (/^(?:if|for|while|switch|catch|return|function|def|print|len|str|String|require|import)$/.test(callee)) continue;
      const open = callAt(flat, callee.match(/[\w$]+$/)[0]);
      if (open < 0) continue;
      const end = closeParen(flat, open);
      if (end < 0) continue;
      const args = splitArgs(flat.slice(open + 1, end)).map((a) => taintOf(a.replace(/^\w+\s*=(?!=)\s*/, fam === 'py' ? '' : '$&')));
      if (args.some(Boolean)) res.calls.push({ callee, args, line: at, within: top().fn });
    }

    // ---------- leave functions ----------
    if (fam !== 'py') {
      for (const c of code) {
        if (c === '{') depth++;
        else if (c === '}') {
          depth--;
          while (frames.length > 1 && depth <= top().depth) frames.pop();
        }
      }
    }
    i = j;
  }
  return res;

  function sinksIn(flat, line) {
    for (const s of sinks) {
      if (s.stmt) {
        if (!s.stmt.test(flat)) continue;
        const t = taintOf(flat.replace(s.stmt, ''));
        if (t) record(s.kind, t, line);
        continue;
      }
      const re = s.assign || s.re;
      re.lastIndex = 0;
      for (const m of flat.matchAll(re)) {
        if (s.when && !s.when.test(flat)) continue;
        if (s.not && s.not.test(flat)) continue;
        if (s.assign) {
          const t = taintOf(flat.slice(m.index + m[0].length).replace(/;.*$/, ''));
          if (t) record(s.kind, t, line);
          continue;
        }
        const open = m.index + m[0].length - 1;
        const paren = flat[open] === '(' ? open : flat.indexOf('(', m.index);
        const end = closeParen(flat, paren);
        const args = splitArgs(flat.slice(paren + 1, end < 0 ? undefined : end));
        for (const k of s.args) {
          const a = args[k];
          if (!a || /^(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[\w$]+\s*=>)/.test(a)) continue;
          const t = taintOf(a);
          if (!t) continue;
          // A bound parameter list or an unrelated `.get(key)` is not a query.
          if (s.sql && !(t.sql || SQL_WORD.test(a))) continue;
          if (s.sql && /^\s*\[/.test(a)) continue;
          if (s.html && !(t.html || HTML_WORD.test(a))) continue;
          if (s.leads && !leads(a, t)) continue;
          record(s.kind, t, line);
          break;
        }
      }
    }
  }

  function assign(flat, line) {
    let m;
    const put = (name, t, expr) => {
      const frame = [...frames].reverse().find((f) => f.vars.has(name)) || top();
      if (!t) return void frame.vars.delete(name);
      frame.vars.set(name, { origins: t.origins, steps: t.steps.length > 5 ? t.steps : [...t.steps, { file: rel, line }], safe: t.safe, sql: t.sql || SQL_WORD.test(expr), html: t.html || HTML_WORD.test(expr), fixedStart: !leads(expr, t) });
    };
    if (fam === 'js') {
      if ((m = flat.match(/^\s*(?:export\s+)?(?:const|let|var)\s*\{([^=]*)\}\s*(?::[^=]*)?=\s*(.+)$/))) {
        const t = taintOf(m[2]);
        for (const part of splitArgs(m[1])) {
          const [k, alias] = part.replace(/=.*$/, '').split(':').map((x) => x.trim().replace(/^\.\.\./, ''));
          if (/^[\w$]+$/.test(alias || k)) put(alias || k, t && { ...t, safe: new Set(t.safe) }, m[2]);
        }
        return;
      }
      if ((m = flat.match(/^\s*for\s*(?:await\s*)?\(\s*(?:const|let|var)\s+([\w$]+)\s+(?:of|in)\s+(.+?)\)\s*\{?/))) return put(m[1], taintOf(m[2]), m[2]);
      if ((m = flat.match(/^\s*(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=]*)?=(?!=|>)\s*(.+)$/) || flat.match(/^\s*([\w$]+)\s*=(?!=|>)\s*(.+)$/))) return put(m[1], functionAt(flat, fam) ? null : taintOf(m[2].replace(/;\s*$/, '')), m[2]);
      if ((m = flat.match(/^\s*([\w$]+)\s*\+=\s*(.+)$/))) {
        const t = taintOf(m[2]);
        if (t) {
          const old = find(m[1]);
          put(m[1], { ...t, sql: true && (old?.sql || SQL_WORD.test(m[2])) }, m[2]);
        }
      }
      return;
    }
    if (fam === 'py') {
      if ((m = flat.match(/^\s*(?:async\s+)?for\s+([\w, ]+)\s+in\s+(.+):\s*$/))) {
        for (const n of m[1].split(',')) put(n.trim(), taintOf(m[2]), m[2]);
        return;
      }
      if ((m = flat.match(/^\s*(?:async\s+)?with\s+(.+)\s+as\s+(\w+)\s*:\s*$/))) return;
      if ((m = flat.match(/^\s*([A-Za-z_][\w, ]*?)\s*(?::[^=]+)?=(?!=)\s*(.+)$/))) for (const n of m[1].split(',')) put(n.trim(), taintOf(m[2]), m[2]);
      else if ((m = flat.match(/^\s*(\w+)\s*\+=\s*(.+)$/))) {
        const t = taintOf(m[2]);
        if (t) put(m[1], t, m[2]);
      }
      return;
    }
    if (fam === 'php') {
      if ((m = flat.match(/^\s*\$(\w+)\s*=(?![=>])\s*(.+?);?\s*$/))) put(m[1], taintOf(m[2]), m[2]);
      else if ((m = flat.match(/^\s*\$(\w+)\s*\.=\s*(.+?);?\s*$/))) {
        const t = taintOf(m[2]);
        if (t) put(m[1], t, m[2]);
      }
      return;
    }
    if ((m = flat.match(/^\s*(?:var\s+)?([\w, ]+?)\s*(?::=|=(?!=))\s*(.+)$/))) for (const n of m[1].split(',')) if (n.trim() !== '_') put(n.trim(), /^err$/.test(n.trim()) ? null : taintOf(m[2]), m[2]);
  }
}

/** Position of the parenthesis that opens the first call to `name`. */
function callAt(s, name) {
  for (let i = s.indexOf(name); i >= 0; i = s.indexOf(name, i + 1)) {
    if (/[\w$]/.test(s[i - 1] || '')) continue;
    let j = i + name.length;
    while (s[j] === ' ') j++;
    if (s[j] === '(') return j;
  }
  return -1;
}

/** Does the next line belong to this statement? */
function continues(stmt, next, fam) {
  const t = stmt.trimEnd();
  if (/(?:=>|\))\s*(?::\s*[\w<>[\]| ,.]+)?\s*\{$/.test(t) || (fam !== 'py' && /\{$/.test(t) && !/[=(,:[]\s*\{$/.test(t))) return false;
  let depth = 0;
  let q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
  }
  if (q === '`' || depth > 0) return true;
  if (fam === 'py') return /\\$/.test(t);
  return /(?:[=+,?:&|]|\.)$/.test(t) && !/[;{}]$/.test(t) ? true : /^\s*(?:\.(?!\.)|\?\.|->|\+|&&|\|\||\?\s|:\s)/.test(next) && !/[;{}]$/.test(t);
}

function functionAt(flat, fam) {
  for (const re of FUNCTION[fam]) {
    const m = flat.match(re);
    if (!m) continue;
    const open = flat.indexOf('(', m.index + m[0].length - 1);
    if (open < 0) {
      const one = flat.slice(m.index + m[0].length).match(/^([\w$]+)\s*=>\s*(.*)$/);
      return one ? { name: m[1], params: [{ names: [one[1]] }], inline: /\{\s*$/.test(one[2]) ? undefined : one[2] } : null;
    }
    const end = closeParen(flat, open);
    if (end < 0) continue;
    const rest = flat.slice(end + 1);
    const arrow = rest.match(/^\s*(?::[^={]{0,120})?=>\s*(.*)$/);
    const inline = arrow && !/^\{/.test(arrow[1].trim()) ? arrow[1] : undefined;
    return { name: m[1], params: params(flat.slice(open + 1, end), fam), inline };
  }
  if (fam === 'js' && flat.includes('=>') && /\{\s*$/.test(flat)) {
    const m = flat.match(ANON_JS);
    if (m) return { name: '', params: params(m[1] ?? m[2] ?? '', fam) };
  }
  return null;
}

function params(src, fam) {
  return splitArgs(src).map((p) => {
    if (fam === 'php') return { names: [p.match(/\$(\w+)/)?.[1]].filter(Boolean), typed: /^\??(?:int|float|bool)\b/.test(p) };
    if (fam === 'go') return { names: [p.split(/\s+/)[0]].filter((x) => /^\w+$/.test(x)), typed: /\s(?:u?int\d*|bool|float\d+)$/.test(p) };
    if (fam === 'py') {
      const name = p.replace(/^\*+/, '').split(/[:=]/)[0].trim();
      const skip = /^(?:self|cls|request|db|session)$/.test(name) || /Depends\(|Security\(|:\s*(?:Optional\[)?(?:int|float|bool|UUID|date|datetime|Request|Response|Session|AsyncSession|BackgroundTasks|WebSocket)\b/.test(p);
      return { names: /^\w+$/.test(name) ? [name] : [], typed: skip };
    }
    const destructured = p.match(/^\{([\s\S]*?)\}/);
    if (destructured) return { names: splitArgs(destructured[1]).map((x) => (x.split(':')[1] || x.split('=')[0]).split('=')[0].trim().replace(/^\.\.\./, '')).filter((x) => /^[\w$]+$/.test(x)) };
    const name = p.replace(/^(?:public|private|protected|readonly)\s+/, '').split(/[:=?]/)[0].trim().replace(/^\.\.\./, '');
    return { names: /^[\w$]+$/.test(name) ? [name] : [], typed: /:\s*(?:number|boolean|Date)\b/.test(p) };
  });
}

/** `if (!ALLOWED.includes(x))`, `if x not in ALLOWED`, `if (!/^\w+$/.test(x))`: after this the value is one the author chose. */
function clearChecked(flat, find, fam) {
  const name = fam === 'php' ? String.raw`\$(\w+)` : String.raw`([\w$]+)`;
  const checks = [
    new RegExp(String.raw`(?:\.\s*(?:includes|has|test|match|contains|exec|fullmatch)|\b(?:in_array|preg_match|re\.(?:match|fullmatch|search)|\w*(?:[vV]alid|[aA]llow|[sS]afe)\w*|slices\.Contains|\w+\.MatchString))\s*\([^()]*?(?<![\w$.])${name}\b`, 'g'),
    new RegExp(String.raw`(?<![\w$.])${name}\s+(?:not\s+)?in\s+[A-Z_a-z{(\[]`, 'g'),
    new RegExp(String.raw`(?<![\w$.])${name}\s*(?:\??\.)\s*(?:match|startsWith|startswith|is_relative_to)\s*\((?!\s*['"\x60]https?)`, 'g'),
    new RegExp(String.raw`\b(?:strings\.HasPrefix|str_starts_with|strpos)\s*\(\s*${name}\b`, 'g'),
    new RegExp(String.raw`!\s*[A-Za-z_$][\w$.]*\[\s*${name}\s*\]`, 'g'),
    new RegExp(String.raw`(?<![\w$.])${name}\s*\)?\s*[!=]==?\s*['"](?!(?:undefined|null|string|object|number)?['"])`, 'g'),
  ];
  for (const re of checks) {
    for (const m of flat.matchAll(re)) {
      const t = find(m[1]);
      if (!t) continue;
      for (const k of RULE_BY_KIND.keys()) t.safe.add(k);
    }
  }
}

function readImports(lines, fam, out) {
  const all = lines.slice(0, 400);
  for (let i = 0; i < all.length; i++) {
    let l = all[i];
    if (fam === 'js') {
      if (/^\s*import\s*(?:type\s*)?\{[^}]*$/.test(l) || /^\s*const\s*\{[^}]*$/.test(l)) for (let j = i + 1; j < all.length && j - i < 40; j++) {
        l += ` ${all[j]}`;
        if (all[j].includes('}')) break;
      }
      let m = l.match(/^\s*import\s+(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s+as\s+([\w$]+))?\s*from\s*['"]([^'"]+)['"]/) || null;
      if (m) {
        if (m[1]) out.set(m[1], { from: m[4], name: 'default' });
        if (m[3]) out.set(m[3], { from: m[4], name: '*' });
        for (const p of (m[2] || '').split(',')) {
          const [a, b] = p.trim().split(/\s+as\s+/);
          if (a) out.set((b || a).trim(), { from: m[4], name: a.trim() });
        }
        continue;
      }
      m = l.match(/^\s*(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/);
      if (m) {
        if (m[1]) out.set(m[1], { from: m[3], name: '*' });
        for (const p of (m[2] || '').split(',')) {
          const [a, b] = p.trim().split(/\s*:\s*/);
          if (a) out.set((b || a).trim(), { from: m[3], name: a.trim() });
        }
      }
    } else if (fam === 'py') {
      const m = l.match(/^\s*from\s+([.\w]+)\s+import\s+\(?\s*([^)#]+)/);
      if (m) for (const p of m[2].split(',')) {
        const [a, b] = p.trim().split(/\s+as\s+/);
        if (a) out.set((b || a).trim(), { from: m[1], name: a.trim() });
      }
      const n = l.match(/^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?/);
      if (n) out.set(n[2] || n[1].split('.').pop(), { from: n[1], name: '*' });
    }
  }
}

// ---------- the whole repository ----------

/** Join what each file learned: follow calls into helpers in the same file and in imported ones. */
export function connect(files) {
  const byPath = new Map(files.map((f) => [f.rel, f]));
  const resolve = (from, spec, lang) => {
    if (lang === 'py') {
      const dots = spec.match(/^\.*/)[0].length;
      const dir = from.split('/').slice(0, -1);
      const parts = spec.slice(dots).split('.').filter(Boolean);
      const bases = dots ? [dir.slice(0, dir.length - (dots - 1))] : [dir, [], ['src'], ['app']];
      for (const base of bases) for (const tail of [`${parts.join('/')}.py`, `${parts.join('/')}/__init__.py`]) {
        const p = [...base, tail].join('/');
        if (byPath.has(p)) return byPath.get(p);
      }
      return null;
    }
    let base = null;
    if (spec.startsWith('.')) base = normalize([...from.split('/').slice(0, -1), ...spec.split('/')]);
    else if (/^[@~]\//.test(spec)) base = spec.slice(2);
    if (base === null) return null;
    for (const root of spec.startsWith('.') ? [''] : ['src/', '', 'app/']) {
      const b = root + base.replace(/\.(?:js|mjs|cjs)$/, '');
      for (const ext of ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '/index.ts', '/index.js', '/index.tsx', '/index.mjs']) if (byPath.has(b + ext)) return byPath.get(b + ext);
    }
    return null;
  };
  const target = (file, callee) => {
    const [obj, method] = callee.includes('.') ? callee.split('.') : callee.split(/->|::/);
    const py = file.rel.endsWith('.py');
    if (method === undefined) {
      if (file.fns.has(obj)) return file.fns.get(obj);
      const imp = file.imports.get(obj);
      const mod = imp && resolve(file.rel, imp.from, py ? 'py' : 'js');
      return mod ? mod.fns.get(imp.name) || (imp.name === 'default' || imp.name === '*' ? mod.fns.get(obj) || (mod.fns.size === 1 ? [...mod.fns.values()][0] : null) : null) : null;
    }
    if (/^(?:this|self|\$this)$/.test(obj)) return file.fns.get(method) || null;
    const imp = file.imports.get(obj);
    if (!imp) return null;
    let mod = resolve(file.rel, imp.from, py ? 'py' : 'js');
    if (!mod && py) mod = resolve(file.rel, `${imp.from}.${imp.name}`, 'py');
    return mod?.fns.get(method) || null;
  };

  const hits = files.flatMap((f) => f.hits.map((h) => ({ ...h, file: f.rel })));
  // Three rounds carry a value through helpers that call helpers.
  for (let round = 0; round < 3; round++) {
    let grew = false;
    for (const f of files) {
      for (const c of f.calls) {
        const fn = target(f, c.callee);
        if (!fn || fn === c.within) continue;
        c.args.forEach((t, index) => {
          if (!t) return;
          for (const s of fn.sinks) {
            if (s.index !== index || t.safe.has(s.kind)) continue;
            const steps = [...t.steps, { file: f.rel, line: c.line }, ...s.steps];
            const real = t.origins.find((o) => o.source);
            if (real) hits.push({ kind: s.kind, file: s.file, line: s.line, source: real.source, steps });
            else for (const o of t.origins) {
              if (o.fn.sinks.length > 60 || o.fn.sinks.some((x) => x.kind === s.kind && x.line === s.line && x.file === s.file && x.index === o.index)) continue;
              o.fn.sinks.push({ ...s, index: o.index, steps: steps.slice(0, 12) });
              grew = true;
            }
          }
        });
      }
    }
    if (!grew) break;
  }
  const seen = new Set();
  return hits
    .map((h) => ({ ...h, steps: h.steps.filter((s, i, a) => !i || s.file !== a[i - 1].file || s.line !== a[i - 1].line) }))
    .filter((h) => {
      const k = `${h.kind}:${h.file}:${h.line}`;
      return seen.has(k) ? false : seen.add(k);
    });
}

function normalize(parts) {
  const out = [];
  for (const p of parts) {
    if (p === '..') out.pop();
    else if (p && p !== '.') out.push(p);
  }
  return out.join('/');
}

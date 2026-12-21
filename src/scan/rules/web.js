// Web application weaknesses: XSS, SSRF, open redirect, CSRF, CORS, auth, deserialization, XXE, config.
const JS = ['js', 'ts'];

export default [
  // ---------- XSS ----------
  {
    id: 'NMS-WEB-001', title: 'HTML sink assigned dynamic content (DOM XSS)', severity: 'high', cwe: 'CWE-79', owasp: 'A03', langs: [...JS, 'html'],
    pattern: /\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!["'`]\s*["'`]?;?\s*$)(?!["'][^"'$]*["']\s*;)|\binsertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(/,
    notIf: /DOMPurify\.sanitize|sanitizeHtml\(|escapeHtml\(|textContent/,
    confidence: 0.5,
  },
  {
    id: 'NMS-WEB-002', title: 'React dangerouslySetInnerHTML without sanitizer', severity: 'high', cwe: 'CWE-79', owasp: 'A03', langs: JS,
    pattern: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!DOMPurify|sanitize|purify)/,
    confidence: 0.55,
  },
  {
    id: 'NMS-WEB-003', title: 'Vue v-html or Angular bypassSecurityTrust', severity: 'medium', cwe: 'CWE-79', owasp: 'A03', langs: [...JS, 'html'],
    pattern: /\bv-html\s*=|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(/,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-004', title: 'Request input echoed into the response', severity: 'high', cwe: 'CWE-79', owasp: 'A03', langs: JS,
    pattern: /res\.(?:send|write|end)\s*\(\s*(?:`[^`]*\$\{\s*(?:req|request)\.(?:query|params|body)|["'][^"']*<[^"']*["']\s*\+\s*(?:req|request)\.)/,
    confidence: 0.7,
  },
  {
    id: 'NMS-WEB-005', title: 'Unescaped output of request data', severity: 'high', cwe: 'CWE-79', owasp: 'A03', langs: ['php'],
    pattern: /\b(?:echo|print|printf)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER\[['"](?:PHP_SELF|REQUEST_URI|QUERY_STRING))/,
    notIf: /htmlspecialchars|htmlentities|strip_tags|intval|esc_html|esc_attr/,
    confidence: 0.8,
  },
  {
    id: 'NMS-WEB-006', title: 'Autoescape disabled or |safe on user data', severity: 'medium', cwe: 'CWE-79', owasp: 'A03', langs: ['py', 'html'],
    pattern: /autoescape\s*=\s*False|\{\{[^}]*\|\s*safe\s*\}\}|mark_safe\s*\(|Markup\s*\(\s*(?:request|f["'])/,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-007', title: 'Unescaped template output (raw / <%- / {{{ )', severity: 'medium', cwe: 'CWE-79', owasp: 'A03', langs: ['*'],
    pattern: /<%-\s*(?!include)|\{\{\{[^}]+\}\}\}|\{!!\s*\$|\braw\s*\(\s*@?(?:params|request)|\.html_safe\b/,
    confidence: 0.4,
  },
  // ---------- SSRF ----------
  {
    id: 'NMS-WEB-010', title: 'Outbound request to a URL from user input (SSRF)', severity: 'high', cwe: 'CWE-918', owasp: 'A10', langs: JS,
    pattern: /(?:fetch|axios(?:\.(?:get|post|put|request))?|got|request|needle|superagent\.(?:get|post)|http\.get|https\.get|undici\.request)\s*\(\s*(?:(?:req|request|ctx)\.(?:query|body|params)|`[^`]*\$\{\s*(?:req|request)\.)/,
    confidence: 0.7,
  },
  {
    id: 'NMS-WEB-011', title: 'Outbound request to a URL from user input (SSRF)', severity: 'high', cwe: 'CWE-918', owasp: 'A10', langs: ['py'],
    pattern: /(?:requests|httpx|urllib\.request|urllib3|aiohttp\.ClientSession\(\))\.?(?:get|post|put|request|urlopen)?\s*\(\s*(?:request\.(?:args|form|json|GET|POST|values)|f["'][^"']*\{\s*request\.)/,
    confidence: 0.7,
  },
  {
    id: 'NMS-WEB-012', title: 'Outbound request to user-supplied URL (SSRF)', severity: 'high', cwe: 'CWE-918', owasp: 'A10', langs: ['php', 'go', 'java', 'rb'],
    pattern: /(?:curl_setopt\([^,]+,\s*CURLOPT_URL,\s*\$_(?:GET|POST)|file_get_contents\s*\(\s*\$_(?:GET|POST)|http\.Get\s*\(\s*r\.(?:URL\.Query|FormValue)|new URL\s*\(\s*request\.getParameter|open-uri|URI\.open\s*\(\s*params)/,
    confidence: 0.7,
  },
  // ---------- Open redirect ----------
  {
    id: 'NMS-WEB-020', title: 'Redirect to a URL from user input', severity: 'medium', cwe: 'CWE-601', owasp: 'A01', langs: [...JS, 'py', 'php', 'rb'],
    pattern: /(?:res\.redirect|redirect|HttpResponseRedirect|header\s*\(\s*["']Location:|redirect_to|window\.location(?:\.href)?\s*=)\s*\(?\s*[^;)]*(?:req(?:uest)?\.(?:query|params|body|args|GET|POST)|\$_(?:GET|POST|REQUEST)|params\[|URLSearchParams|location\.(?:search|hash))/,
    confidence: 0.6,
  },
  // ---------- CORS / CSRF / cookies ----------
  {
    id: 'NMS-WEB-030', title: 'CORS allows any origin with credentials', severity: 'high', cwe: 'CWE-942', owasp: 'A05', langs: ['*'],
    pattern: /(?:origin\s*:\s*(?:true|["']\*["']|\(\s*origin\s*,\s*cb\s*\)\s*=>\s*cb\(null,\s*true)|Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*["']\*["'])/i,
    confidence: 0.5,
  },
  {
    id: 'NMS-WEB-031', title: 'CSRF protection disabled', severity: 'medium', cwe: 'CWE-352', owasp: 'A01', langs: ['*'],
    pattern: /csrf\(\)\.disable\(\)|@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*:\s*false|protect_from_forgery\s+with:\s*:null_session|skip_before_action\s+:verify_authenticity_token|VerifyCsrfToken.*except/,
    confidence: 0.6,
  },
  {
    id: 'NMS-WEB-032', title: 'Session cookie without Secure/HttpOnly', severity: 'medium', cwe: 'CWE-614', owasp: 'A05', langs: ['*'],
    pattern: /(?:httpOnly|httponly|HttpOnly)\s*[:=]\s*(?:false|False)|(?:secure|SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*[:=]\s*(?:false|False)\b/,
    confidence: 0.5,
  },
  // ---------- Auth / JWT ----------
  {
    id: 'NMS-WEB-040', title: 'JWT decoded without signature verification', severity: 'critical', cwe: 'CWE-347', owasp: 'A07', langs: ['*'],
    pattern: /jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|verify_signature["']?\s*:\s*False|options\s*=\s*\{[^}]*verify)|algorithms?\s*[:=]\s*\[?\s*["']none["']|\.decode\s*\(\s*token\s*\)\s*(?:;|$)|ignoreExpiration\s*:\s*true/i,
    confidence: 0.7,
  },
  {
    id: 'NMS-WEB-041', title: 'JWT signed with a hardcoded or weak secret', severity: 'high', cwe: 'CWE-798', owasp: 'A07', langs: [...JS, 'py'],
    pattern: /jwt\.(?:sign|encode)\s*\([^)]*,\s*["'][^"']{1,32}["']/,
    confidence: 0.65,
  },
  {
    id: 'NMS-WEB-042', title: 'Password compared with == (timing / plaintext storage)', severity: 'medium', cwe: 'CWE-256', owasp: 'A07', langs: ['*'],
    pattern: /(?:password|passwd|pwd)\s*===?\s*(?:req|request|user|input|body)\.|(?:req|request|body)\.(?:password|passwd)\s*===?\s*\w+\.(?:password|passwd)\b/i,
    confidence: 0.55,
  },
  // ---------- Deserialization / XXE ----------
  {
    id: 'NMS-WEB-050', title: 'Unsafe deserialization', severity: 'critical', cwe: 'CWE-502', owasp: 'A08', langs: ['py'],
    pattern: /\b(?:pickle|cPickle|dill|shelve|joblib)\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader)|yaml\.unsafe_load|marshal\.loads?\s*\(|torch\.load\s*\((?![^)]*weights_only\s*=\s*True)/,
    confidence: 0.65,
  },
  {
    id: 'NMS-WEB-051', title: 'Unsafe deserialization', severity: 'critical', cwe: 'CWE-502', owasp: 'A08', langs: ['java', 'kotlin', 'cs', 'php', 'rb', ...JS],
    pattern: /new ObjectInputStream|\.readObject\s*\(|XMLDecoder|BinaryFormatter|NetDataContractSerializer|\bunserialize\s*\(\s*\$|Marshal\.load|YAML\.load\s*\((?!.*safe)|node-serialize|serialize-javascript.*unserialize|funcster/,
    confidence: 0.6,
  },
  {
    id: 'NMS-WEB-052', title: 'XML parser with external entities enabled (XXE)', severity: 'high', cwe: 'CWE-611', owasp: 'A05', langs: ['*'],
    pattern: /resolve_entities\s*=\s*True|XMLParser\([^)]*(?:no_network\s*=\s*False|huge_tree)|libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT|noent\s*:\s*true|DocumentBuilderFactory\.newInstance\(\)(?![\s\S]{0,300}disallow-doctype-decl)|xml\.etree\.ElementTree\.parse|xml\.dom\.minidom\.parse/,
    confidence: 0.45,
  },
  // ---------- Misconfiguration ----------
  {
    id: 'NMS-WEB-060', title: 'Debug mode enabled', severity: 'medium', cwe: 'CWE-489', owasp: 'A05', langs: ['py', ...JS, 'php', 'env'],
    pattern: /\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|app\.debug\s*=\s*true|APP_DEBUG\s*=\s*true|display_errors\s*[=,]\s*["']?(?:1|on|true)/i,
    notIf: /if\s|settings\.dev|development/i,
    confidence: 0.5,
  },
  {
    id: 'NMS-WEB-061', title: 'TLS certificate verification disabled', severity: 'high', cwe: 'CWE-295', owasp: 'A02', langs: ['*'],
    pattern: /verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)|ServerCertificateValidationCallback\s*=.*true|TrustAllCerts|setHostnameVerifier\(.*ALLOW_ALL|ssl\._create_unverified_context|check_hostname\s*=\s*False/,
    confidence: 0.75,
  },
  {
    id: 'NMS-WEB-062', title: 'Mass assignment from request body', severity: 'medium', cwe: 'CWE-915', owasp: 'A08', langs: [...JS, 'rb', 'py'],
    pattern: /(?:\.create|\.update|\.insert|Object\.assign|\.findByIdAndUpdate|\.updateOne|new\s+[A-Z]\w*)\s*\(\s*(?:[^,)]*,\s*)?(?:req|request)\.body\s*[,)]|params\.permit!|\.update_attributes\(\s*params\[|\*\*request\.(?:json|form|data)/,
    confidence: 0.5,
  },
  {
    id: 'NMS-WEB-063', title: 'Prototype pollution via unsafe merge', severity: 'high', cwe: 'CWE-1321', owasp: 'A08', langs: JS,
    pattern: /(?:_\.merge|_\.defaultsDeep|\$\.extend\s*\(\s*true|deepmerge|merge-deep|lodash\.set|_\.set|setWith)\s*\([^)]*(?:req|request)\.(?:body|query)|\[\s*(?:key|k|prop|name)\s*\]\s*=\s*(?:req|request|value|val)\b/,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-064', title: 'Regular expression built from user input (ReDoS)', severity: 'medium', cwe: 'CWE-1333', owasp: 'A05', langs: [...JS, 'py'],
    pattern: /new\s+RegExp\s*\(\s*(?:req|request)\.|re\.(?:compile|match|search|fullmatch)\s*\(\s*request\./,
    confidence: 0.6,
  },
  {
    id: 'NMS-WEB-065', title: 'Express app without helmet or rate limiting on auth route', severity: 'low', cwe: 'CWE-307', owasp: 'A07', langs: JS,
    pattern: /app\.post\s*\(\s*["']\/(?:api\/)?(?:login|signin|auth|token|password|reset|otp|verify)["']\s*,\s*(?:async\s*)?\(/,
    confidence: 0.35,
  },
  {
    id: 'NMS-WEB-066', title: 'Missing authorization check on admin route', severity: 'medium', cwe: 'CWE-862', owasp: 'A01', langs: JS,
    pattern: /(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*["']\/(?:api\/)?admin[^"']*["']\s*,\s*(?:async\s*)?\(\s*req/,
    confidence: 0.45,
  },
  // ---------- Trust, identity and access (lessons from real-world support desk reviews) ----------
  {
    id: 'NMS-WEB-070', title: 'Inline-serving decision compares a content type as an exact string', severity: 'medium', cwe: 'CWE-79', owasp: 'A03', langs: ['*'],
    // "image/svg+xml; charset=utf-8" or "IMAGE/SVG+XML" slips past an exact compare and renders inline.
    pattern: /(?:[!=]==?\s*["'`]image\/svg\+xml["'`]|["'`]image\/svg\+xml["'`]\s*[!=]==?|(?:startsWith|startswith|HasPrefix)\s*\(\s*(?:\w+\s*,\s*)?["'`]image\/["'`]\s*\)\s*(?:&&|and)\s*\w+\s*!==?\s*["'`]image\/svg)/,
    notIf: /ParseMediaType|parse_header|parseMediaType|content-type\.parse|split\(\s*["'];["']\s*\)/i,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-071', title: 'HTML sanitized with regular expressions', severity: 'medium', cwe: 'CWE-79', owasp: 'A03', langs: ['*'],
    // Regex strippers miss split tags (<scr<script></script>ipt>), entity-encoded schemes (jav&#x61;script:) and
    // slash-separated attributes (<img/src=x/onerror=...>). Use a parser-based allowlist sanitizer.
    pattern: /(?:MustCompile|regexp\.Compile|re\.compile|new RegExp|preg_replace|re\.sub|gsub|\.replace(?:All)?\s*\(\s*\/)[^\n]{0,60}(?:<\s*\(?\??(?:[a-z]*:)?\)?\s*\(?script|on\[a-z\]|on\\w|\\son[a-z\[]|javascript:)/i,
    notIf: /DOMPurify|bluemonday|sanitize-html|sanitizeHtml\(|bleach\.clean|html\.Parse|NewTokenizer|nh3/,
    confidence: 0.5,
  },
  {
    id: 'NMS-WEB-072', title: 'LIKE pattern built from input without escaping % and _', severity: 'low', cwe: 'CWE-155', owasp: 'A03', langs: ['*'],
    pattern: /(?:["'`]%["'`]\s*\+\s*[\w.()[\]]+\s*\+\s*["'`]%["'`]|`%\$\{[^}]+\}%`|f["']%\{[^}]+\}%["']|["']%%?s%["']\s*%|Sprintf\(\s*["']%%%s%%["'])/,
    notIf: /ESCAPE|escapeLike|escape_like|likeEscape|LikeEscape|replace\([^)]*["']%/i,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-073', title: 'Next number taken from MAX(...)+1 (duplicates under concurrency)', severity: 'medium', cwe: 'CWE-362', owasp: 'A04', langs: ['*'],
    // Two writers read the same MAX under READ COMMITTED; one insert fails or both share the number.
    pattern: /(?:COALESCE\s*\(\s*)?MAX\s*\(\s*[\w.]+\s*\)\s*(?:,\s*\d+\s*\))?\s*\+\s*1\b/i,
    notIf: /^\s*(?:\/\/|#|--|\*|\/\*)/,
    confidence: 0.5,
  },
  {
    id: 'NMS-WEB-074', title: 'Sender identity taken from the Reply-To header', severity: 'medium', cwe: 'CWE-290', owasp: 'A07', langs: ['*'],
    // Reply-To is not authenticated by SPF/DKIM/DMARC; a forged one can impersonate a customer and join their thread.
    pattern: /(?:\.get|\.Get|AddressList|get_all|getHeader|getAll|headers?\s*\[)\s*\(?\s*["']reply-to["']/i,
    notIf: /\.(?:set|Set|add|Add|append)\s*\(|setHeader|=\s*$/,
    confidence: 0.4,
  },
  {
    id: 'NMS-WEB-075', title: 'Page shows a message taken from the URL (content spoofing)', severity: 'low', cwe: 'CWE-451', owasp: 'A03', langs: [...JS, 'html'],
    // ?error=Your+account+is+locked.+Call+... puts attacker text on the real login page.
    pattern: /(?:textContent|innerText|innerHTML|\.text\s*\()\s*=?\s*[^;\n]*(?:searchParams|URLSearchParams\([^)]*\)|params)\.get\(\s*["'][^"']*(?:err|msg|message|notice|alert|reason)[^"']*["']\s*\)/i,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-076', title: 'Identity provider error_description forwarded to the user', severity: 'low', cwe: 'CWE-451', owasp: 'A07', langs: ['*'],
    pattern: /error_description[^\n]*(?:redirect|Redirect|Location|render|res\.send)|(?:redirect|Redirect|Location)[^\n]*error_description/,
    confidence: 0.45,
  },
  {
    id: 'NMS-WEB-077', title: 'Bot token in the request URL can leak through error messages', severity: 'low', cwe: 'CWE-532', owasp: 'A09', langs: ['*'],
    // Go's *url.Error, Python's requests exceptions and Node fetch errors print the full URL; store or log the cause only.
    pattern: /api\.telegram\.org\/(?:file\/)?bot["'`]?\s*(?:\+|\$\{|%s|\{)/,
    confidence: 0.4,
  },
  {
    id: 'NMS-WEB-078', title: 'Client IP taken from the first X-Forwarded-For entry (spoofable)', severity: 'medium', cwe: 'CWE-348', owasp: 'A07', langs: ['*'],
    // The client writes the leftmost entry; only the hops added by your own proxies can be trusted (walk from the right).
    pattern: /(?:split\(\s*["'],\s*["']\s*\)\s*\[\s*0\s*\]|Split\([^)]*["'],["']\)\[0\]|split\(\s*["'],["']\s*\)\[0\]|\.split\(","\)\.first)/,
    requiresNear: { lines: 4, re: /x-forwarded-for|forwarded-for|X_FORWARDED_FOR/i },
    confidence: 0.6,
  },
  {
    id: 'NMS-WEB-079', title: 'Request handler loads data with no user (skips the visibility filter)', severity: 'medium', cwe: 'CWE-862', owasp: 'A01', langs: ['go'],
    // A nil user often means "system" and bypasses per-user scoping, e.g. a history panel listing other teams' records.
    pattern: /\b(?:List|Get|Find|Search|Load|Update|Apply)\w*\(\s*(?:ctx|r\.Context\(\)|c\.Request\.Context\(\))\s*,\s*nil\s*,/,
    requiresFile: /http\.ResponseWriter|\*gin\.Context|echo\.Context|fiber\.Ctx/,
    confidence: 0.35,
  },
  {
    id: 'NMS-WEB-080', title: 'One-time token looked up and deleted in separate steps (can be redeemed twice)', severity: 'medium', cwe: 'CWE-367', owasp: 'A07', langs: ['*'],
    // Redeem by deleting (or updating) with a condition and checking the affected row count.
    pattern: /DELETE\s+FROM\s+\w*(?:token|code|otp|link|nonce)s?\b[^\n]*WHERE[^\n]*(?:id|token|code|hash)\s*=\s*(?:\?|\$\d|:\w+|%s)/i,
    requiresNear: { lines: 6, re: /SELECT[^\n]*FROM\s+\w*(?:token|code|otp|link|nonce)s?\b/i },
    notNear: { lines: 4, re: /RowsAffected|rowCount|rowcount|affectedRows|\.changes\b|RETURNING/i },
    confidence: 0.45,
  },
];

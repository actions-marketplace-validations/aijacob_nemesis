// Data-flow rules: request input followed through variables, helper functions and imports to a dangerous call.
// The tracking itself is in src/scan/flow.js.
const LANGS = ['js', 'ts', 'py', 'php', 'go'];
const rule = (id, kind, title, severity, cwe, owasp, why, fix) => ({ id, kind, title, severity, cwe, owasp, langs: LANGS, flow: true, confidence: 0.85, why, fix });

export default [
  rule('NMS-FLOW-001', 'sql', 'Request input reaches a SQL query', 'high', 'CWE-89', 'A03', 'The query text contains the value, so its sender can change what the query does.', 'Pass the value as a bound parameter. Pick table and column names from a fixed list.'),
  rule('NMS-FLOW-002', 'command', 'Request input reaches a shell command', 'critical', 'CWE-78', 'A03', 'Characters such as ; and $( ) in the value start another command on the server.', 'Call the program with an argument array and no shell (execFile, subprocess.run([...])).'),
  rule('NMS-FLOW-003', 'code', 'Request input is run as code', 'critical', 'CWE-95', 'A03', 'Whoever sends the value runs code inside the application.', 'Remove the evaluation. Parse the value as JSON or map allowed names to functions.'),
  rule('NMS-FLOW-004', 'path', 'Request input chooses a file path', 'high', 'CWE-22', 'A01', 'A value with ../ or an absolute path reads or overwrites files outside the intended folder.', 'Resolve the full path and check that it still starts with the base folder plus a separator, or look the file up by id.'),
  rule('NMS-FLOW-005', 'ssrf', 'Request input chooses the address of a server request', 'high', 'CWE-918', 'A10', 'The server can be pointed at internal services or the cloud metadata address.', 'Allow only known hosts, block private and link-local addresses, and check again after each redirect.'),
  rule('NMS-FLOW-006', 'redirect', 'Request input chooses where the user is sent', 'medium', 'CWE-601', 'A01', 'A link to your real site can forward people to a phishing page.', 'Accept only paths that start with a single / or a fixed list of targets.'),
  rule('NMS-FLOW-007', 'html', 'Request input is written into HTML', 'high', 'CWE-79', 'A03', 'A value with a script tag runs in the browser of whoever opens the page.', 'Escape the value for HTML, or let the template engine do it.'),
  rule('NMS-FLOW-008', 'deserialize', 'Request input is deserialized into objects', 'critical', 'CWE-502', 'A08', 'This format can create any object while loading, which runs code.', 'Use JSON and validate its shape (yaml.safe_load for YAML).'),
  rule('NMS-FLOW-009', 'template', 'Request input is compiled as a template', 'critical', 'CWE-1336', 'A03', 'Template syntax in the value runs on the server.', 'Keep the template fixed and pass the value as data.'),
];

// Rules answered by reading a file as a structure instead of matching lines. The checks live in src/audit/.
import { WORKFLOW_CHECKS, DEPENDABOT_CHECKS } from '../../audit/workflow.js';
import { WORKSPACE_CHECKS } from '../../audit/workspace.js';

// Ids are part of people's suppressions, so they are written out and never renumbered.
const CI = {
  'script-injection': '001', 'untrusted-checkout': '002', 'unpinned-action': '003', 'write-all': '004',
  'env-file-injection': '005', 'cache-in-release': '006', 'credentials-in-artifact': '007', 'all-secrets-exposed': '008',
  'secrets-inherit': '009', 'spoofable-bot-check': '010', 'insecure-commands': '011', 'container-password': '012',
  'self-hosted-pr': '013', 'hijacked-action': '014', 'no-permissions': '015', 'long-lived-publish-token': '016',
  'always-true-condition': '017', 'bypassable-contains': '018',
  'agent-open-to-all': '020', 'agent-no-guardrails': '021', 'agent-untrusted-prompt': '022', 'agent-output-executed': '023',
  'dependabot-runs-code': '030', 'dependabot-no-cooldown': '031',
};
const AGT = {
  'worm-file': '001', 'auto-run-payload': '002', 'task-on-open': '003', 'agent-hook': '004', 'agent-api-redirect': '005',
  'agent-approvals-off': '006', 'agent-shell-allowed': '007', 'mcp-auto-enabled': '008', 'mcp-shell-launcher': '009',
  'devcontainer-host-command': '010', 'install-script-payload': '011', 'preinstall-script': '012', 'mcp-attack-tools': '013', 'mcp-open-to-network': '014',
  'hidden-text': '020', 'hidden-instruction': '021', 'agent-exfil-instruction': '022', 'agent-remote-instruction': '023',
  'link-to-agent-config': '030',
};

/** check name -> { ruleId, title, cwe, owasp, why, fix } */
export const AUDITS = {};
const add = (checks, ids, prefix, langs) => {
  for (const [name, c] of Object.entries(checks)) {
    if (!ids[name]) throw new Error(`no rule id for the ${name} check`);
    AUDITS[name] = { id: `${prefix}-${ids[name]}`, langs, audit: true, title: c.title, severity: c.severity, cwe: c.cwe, owasp: /agent|hidden/.test(name) ? 'LLM01' : 'A08', confidence: 0.85, why: c.why, fix: c.fix };
  }
};
add({ ...WORKFLOW_CHECKS, ...DEPENDABOT_CHECKS }, CI, 'NMS-CI', ['yaml']);
add(WORKSPACE_CHECKS, AGT, 'NMS-AGT', ['json', 'toml', 'markdown']);

// The first four exist as line patterns too (the fallback for files that cannot be parsed).
export default Object.values(AUDITS).filter((r) => !/^NMS-CI-00[1-4]$/.test(r.id));

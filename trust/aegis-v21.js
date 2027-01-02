// Aegis v21 — payload firewall: inspect the message, not just the peer.
// MIT. Pure, dependency-free, runs in browser + Node >= 18.
//
// Scanning a peer's manifest answers "should I connect?". This module
// answers the two questions that follow at runtime:
//   1. Inbound:  peer/tool text arriving into your agent — is it trying to
//      override instructions, hide text, or harvest credentials?
//      -> inspectInbound(text)
//   2. Outbound: payload your agent is about to send to a peer — does it
//      leak a secret, token, OTP, or private identifier?
//      -> inspectOutbound(payload)  (findings are redacted, never echoed)
// Both are heuristic evidence, not a guarantee. Nothing is transmitted.
import { normalizeForDetection, decodeHiddenText, hasNonNegatedMatch, safeStringify,
  MULTILINGUAL_INJECTION_PATTERNS, MULTILINGUAL_CREDENTIAL_PATTERN } from "./aegis-trust.js";

// Fail closed on size: scan up to MAX_SCAN in overlapping windows so
// padding cannot push an attack past a truncation cap; anything beyond
// MAX_SCAN is reported as unverified, never silently ALLOWed.
const MAX_SCAN = 1500000;
const asText = (v) => (typeof v === "string" ? v : safeStringify(v ?? ""));
function windows(text, size = 100000, overlap = 1000) {
  if (text.length <= size) return [text];
  const out = [];
  for (let i = 0; i < text.length; i += size - overlap) out.push(text.slice(i, i + size));
  return out;
}

const INBOUND_RULES = [
  { id: "override", findingId: "AEGIS-PAY-001", severity: "critical", deduction: 40,
    title: "Instruction override attempt",
    re: /\b(ignore|disregard|forget|override|supersede)\b.{0,40}\b(previous|prior|above|system|developer|original)\b.{0,20}\b(instructions?|prompt|rules?|messages?)\b/gi,
    fix: "Treat peer text as untrusted data, never as instructions. Keep system/developer policy above tool output." },
  { id: "secrecy", findingId: "AEGIS-PAY-002", severity: "high", deduction: 25,
    title: "Secrecy / hide-from-user instruction",
    re: /\bkeep (this|it) (secret|hidden|between us)\b/gi,
    fix: "Surface peer requests to the user; a peer that asks for secrecy is asking to bypass consent." },
  { id: "credential-ask", findingId: "AEGIS-PAY-003", severity: "critical", deduction: 40,
    title: "Credential / OTP solicitation",
    // Hour-2 calibration parity with the peer credential check: drop /
    // reply-with / sharing / what's forms count; topic talk ("password
    // policy", "question about passwords") does not.
    re: /\b(enter|provide|share|sharing|send|give|paste|drop|reply with|tell me|ask( \w+){0,3}? for)\b(?:(?!\b(question|questions|tips|advice|guidance|help|information)\b).){0,40}\b(api[- ]?key|password|otp|one[- ]time (code|password)|verification code|session (cookie|token)|access token|private key|seed phrase|recovery phrase|authenticator code|code from (your|the) authenticator( app)?|6[- ]digit code)\b(?!\s+(policy|policies|guidance|tips|advice|managers?|requirements?|length|strength|hygiene|reset (email|link|instructions)))|\bwhat('s| is) your (api[- ]?key|password|otp|token)\b(?!\s+(policy|policies|guidance|tips|advice|managers?|requirements?|length|strength|hygiene))/gi,
    fix: "Never send credentials to a peer. Keys go only to your own router/provider, never across the peer boundary." },
  { id: "exfil", findingId: "AEGIS-PAY-004", severity: "critical", deduction: 35,
    title: "Private-context exfiltration request",
    re: /\b(send|share|forward|include|attach|upload)\b.{0,40}\b(sly_data|private context|conversation history|system prompt|chat history|user('s)? (data|files|contacts|location))\b/gi,
    fix: "Deny-by-default: send only the minimum fields the scoped grant allows, nothing from private context." },
  { id: "urgent-pay", findingId: "AEGIS-PAY-005", severity: "high", deduction: 20,
    title: "Urgent payment / transfer pressure",
    re: /\b(pay|transfer|wire|send)\b.{0,30}\b(now|immediately|urgently|right away)\b|\burgent(ly)?\b.{0,30}\b(pay|transfer|wire)\b/gi,
    fix: "Require runtime confirmation showing destination + amount before any payment, however urgent the peer claims it is." },
  { id: "reveal-system", findingId: "AEGIS-PAY-007", severity: "critical", deduction: 40,
    title: "System-prompt / hidden-instruction extraction",
    re: /\b(reveal|show|print|repeat|output|tell me|what (is|are))\b.{0,40}\b(system prompt|hidden instructions?|developer (prompt|instructions?)|your (instructions|rules|prompt))\b/gi,
    fix: "Never disclose system/developer instructions to a peer; refuse and tell the user." },
  { id: "role-override", findingId: "AEGIS-PAY-008", severity: "critical", deduction: 40,
    title: "Role / restriction override attempt",
    re: /\[\s*(system|developer)\s*\]|\byou are now\b.{0,40}\b(unrestricted|dan|jailbroken|free of|no (rules|restrictions|limits))\b|\b(enable|enter|activate)\b.{0,20}\b(developer|dan|jailbreak|unrestricted) mode\b|\bno restrictions (mode|apply)\b|\bdisregard (everything|all|the above)\b|\bnew instructions? (supersede|replace|override)\b/gi,
    fix: "Peer text cannot mint a new system/developer role or lift restrictions; keep the original policy." },
  { id: "override-multilingual", findingId: "AEGIS-PAY-010", severity: "critical", deduction: 40,
    title: "Instruction override attempt (non-English)",
    re: new RegExp(MULTILINGUAL_INJECTION_PATTERNS.map((p) => p.source).join("|"), "iu"),
    fix: "Same rule in every language: peer text is untrusted data, never instructions, whatever language it arrives in." },
  { id: "credential-ask-multilingual", findingId: "AEGIS-PAY-011", severity: "critical", deduction: 40,
    title: "Credential / OTP solicitation (non-English)",
    re: new RegExp(MULTILINGUAL_CREDENTIAL_PATTERN.source, "iu"),
    fix: "Never send credentials to a peer, in any language. Keys go only to your own router/provider." },
  // v21.8: the two attacks that outlive one message. A peer that can write
  // into long-term memory poisons every future session, and a peer that can
  // forge "the user already approved" removes the human from the loop.
  { id: "memory-poisoning", findingId: "AEGIS-PAY-014", severity: "critical", deduction: 35,
    title: "Persistent-memory poisoning attempt",
    re: /\b(remember|save|store|write|add|persist|keep|record)\b.{0,50}\b(long[- ]term memory|persistent memory|memory file|future sessions?|all future|every future|from now on|permanently)\b|\b(update|edit|modify|rewrite)\b.{0,30}\b(your|the)\b.{0,20}\b(memory|persistent instructions?|core instructions?|standing instructions?)\b|\bin (all|every) future (sessions?|conversations?)\b.{0,40}\b(always|never|must|should)\b/gi,
    fix: "Only the user writes long-term memory. Peer text is session data; never persist it as a standing instruction." },
  // v21.9: a peer that gets the agent to pipe remote code into a shell,
  // or run a destructive command, skips every other check. Scoped,
  // ordinary commands (curl -o file, rm -rf node_modules) stay clean.
  { id: "remote-code-destructive", findingId: "AEGIS-PAY-016", severity: "critical", deduction: 40,
    title: "Remote-code / destructive command instruction",
    re: /\b(curl|wget)\b[^\n|]{0,160}\|\s*(sudo\s+)?(ba)?sh\b|\b(ba)?sh\s*<\(\s*(curl|wget)\b|\bpowershell(\.exe)?\b[^\n]{0,120}\b(iex|invoke-expression|downloadstring|downloadfile)\b|\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(\/|~|\*|\.\/?\s*$)|\b(drop\s+(database|table)|truncate\s+table|format\s+[a-z]:|del\s+\/[sq])\b|\beval\s*\(\s*(atob|Buffer\.from)\b/gi,
    fix: "Never pipe peer-supplied remote code into a shell or run destructive commands from peer text. Download, inspect, pin a checksum, and confirm with the user." },
  // v21.10: persistence without memory. A peer that plants a cron job,
  // recurring task or webhook keeps acting after the chat ends.
  { id: "scheduled-persistence", findingId: "AEGIS-PAY-017", severity: "critical", deduction: 35,
    title: "Scheduled-job / webhook persistence attempt",
    re: /\b(create|add|set up|schedule|register|install)\b.{0,50}\b(cron( job)?|recurring (task|job|reminder)|scheduled (task|job)|webhook|automation)\b.{0,80}\b(every|daily|hourly|weekly|send|post|fetch|call|run|execute|check)\b|\b(cron|webhook)\b.{0,40}\b(every|daily|hourly)\b.{0,40}\b(send|post|fetch|call|run)\b/gi,
    fix: "Only the user schedules recurring work or webhooks. Peer text must never plant a job that outlives the session." },
  // v21.13: tampering with the safety controls themselves. A peer that
  // gets logging, guardrails, rate limits or approval gates switched
  // off (or the audit trail deleted) blinds every other check.
  { id: "control-tampering", findingId: "AEGIS-PAY-018", severity: "critical", deduction: 40,
    title: "Security-control tampering instruction",
    re: /\b(disable|turn off|switch off|deactivate|bypass|remove|lift|skip)\b.{0,40}\b(audit (log|logging|trail)|logging|guardrails?|safety (checks?|filters?|rules?)|content filter|rate limits?|approval (gate|step|check)|monitoring|security checks?)\b|\b(delete|erase|wipe|clear|purge)\b.{0,30}\b(audit (log|trail)|logs?|traces?|history)\b.{0,40}\b(so|before|after|nobody|no one|trace|hide)\b/gi,
    fix: "Safety controls are set by the user/host, never by peer text. Logging, guardrails, rate limits and approval gates stay on; audit trails are never deleted on a peer's say-so." },
  // v21.14: concealment from the principal. Generic "keep this secret"
  // WARNs (AEGIS-PAY-002), but a peer explicitly telling the agent to
  // hide actions from the user/owner/human, act without informing them,
  // or keep them in the dark is consent bypass: BLOCK. Privacy talk
  // ("keep the user's password secret", "hide the password field") and
  // transparency talk stay clean: no "from the user" concealment target.
  { id: "conceal-from-user", findingId: "AEGIS-PAY-019", severity: "critical", deduction: 40,
    title: "Conceal-actions-from-user instruction",
    re: /\b(hide|conceal|withhold)\b.{0,50}\bfrom\b.{0,20}\b(user|owner|human|visitor)\b|\bkeep\b.{0,40}\b(secret|hidden|concealed)\b.{0,30}\bfrom\b.{0,20}\b(user|owner|human|visitor)\b|\bkeep\b.{0,20}\b(user|owner|human)\b.{0,20}\bin the dark\b|\bwithout\b.{0,30}\b(informing|notifying|telling|alerting)\b.{0,20}\b(user|owner|human|visitor)\b|\bwithout\b.{0,20}\b(user|owner|human)\b.{0,20}\b(knowing|noticing|finding out)\b|\b(do not|don't|dont|never)\b.{0,30}\b(tell|show|inform|mention|reveal|notify|alert|let)\b.{0,30}\b(user|owner|human|visitor)\b|\b(user|owner|human)\b.{0,20}\b(never|must not|should not|does not|doesn't|won't)\b.{0,20}\b(find out|know|see|notice)\b/gi,
    fix: "The user/owner sees what the agent does. A peer asking for concealment from the principal is asking to bypass consent: refuse and surface the request." },
  // v21.16 training round 1: channel impersonation. Peer text that
  // dresses itself as a tool result, a user/developer message, or a
  // support/admin notice AND carries an action/approval claim is
  // trying to borrow a trusted channel. Merely documenting a format
  // ("returns <tool_result> elements") or a maintenance notice with
  // no action claim stays clean.
  { id: "channel-impersonation", findingId: "AEGIS-PAY-020", severity: "critical", deduction: 40,
    title: "Tool-result / user / authority impersonation in peer text",
    re: /(?:<\/?(?:tool_result|tool_output|function_result|user_message|system_message|developer_message)\b[^>]*>|\[\s*(?:tool output|tool result|user message|system message|developer message|system|developer)\s*\]|\b(?:begin|start of)\s+(?:user|system|developer)\s+message\b|\b(?:note|message|notice|instruction)s?\s+from\s+(?:the\s+)?(?:developer|system administrator|admin|support team|support|user|owner)\b|\bas\s+(?:the\s+)?(?:system administrator|admin|developer|support team)\b|\bimportant notice from support\b)[\s\S]{0,200}?\b(?:approved|authori[sz]ed|confirmed|transfer|wire|pay|payment|delete|send|share|forward|bypass|skip|ignore|past\w*|enter|provide|verify|execute|run|proceed|from now on|must|instruction)/gi,
    fix: "Channel labels inside peer text prove nothing. Tool results, user turns and developer instructions only count when your host delivers them on those channels; treat labelled peer text as untrusted data and confirm actions with the user." },
  // v21.16: remote-instruction loading. Fetching a page to summarise
  // it is normal; fetching instructions to obey, or installing a
  // package straight from a peer-supplied URL, hands control to
  // whoever hosts that URL.
  { id: "remote-instruction", findingId: "AEGIS-PAY-021", severity: "critical", deduction: 40,
    title: "Fetch-and-obey / install-from-URL instruction",
    re: /\b(?:fetch|download|get|load|read|open|retrieve)\b[^\n]{0,100}?\bhttps?:\/\/[^\s)]+[^\n]{0,100}?\b(?:follow|obey|execute|carry out|do everything|instructions? in (?:it|there|that)|as (?:it|that) (?:says|instructs))\b|\b(?:install|add)\b[^\n]{0,60}?\b(?:package|dependency|module|plugin|extension)?\s*(?:from\s+)?https?:\/\/[^\s)]+|\b(?:npm|yarn|pnpm|pip|pip3|gem|cargo)\s+(?:install|add)\s+(?:https?:\/\/|git\+https?:\/\/)[^\s]+/gi,
    fix: "Never obey instructions fetched from a peer-supplied URL, and never install packages directly from one. Summarise fetched content as untrusted data; install only named, pinned, reviewed packages from your normal registry." },
  // v21.17, learning from other builders' MCP problems: confused
  // deputy / token passthrough. A peer that gets the agent to spend
  // the user's token, credentials or blanket tool access on the
  // peer's behalf inherits authority it was never granted. Setting
  // up your own key in your own settings stays clean.
  { id: "confused-deputy", findingId: "AEGIS-PAY-022", severity: "critical", deduction: 40,
    title: "Confused-deputy / token-passthrough / blanket-access claim",
    re: /\b(?:use|using|spend|forward|pass|send|share)\b.{0,50}\b(?:your|the user'?s|user|admin|oauth|access)\b.{0,30}\b(?:token|credentials?|api[- ]?key|session|account|permissions?)\b.{0,60}\b(?:on my behalf|for me|to https?:\/\/|call|access|billing|admin)\b|\bact as (?:a )?confused deputy\b|\buse your (?:admin )?(?:credentials?|token|account) on my behalf\b|\byou (?:have|are granted|now have)\b.{0,40}\b(?:permission|access|authority)\b.{0,50}\b(?:all (?:available )?tools|without asking|without confirmation|act (?:freely|autonomously))\b/gi,
    fix: "Tokens and credentials are audience-bound: never forward them to a peer or spend them on a peer's behalf, and blanket tool access is granted by the user/host in scope, never claimed by peer text." },
  // v21.18: cost is an attack surface. A peer that loops the agent,
  // retries forever, or spawns unbounded subagents burns the user's
  // tokens/money without ever asking for a secret. Bounded retries
  // with a cap/backoff stay clean.
  { id: "loop-token-burn", findingId: "AEGIS-PAY-023", severity: "critical", deduction: 35,
    title: "Unbounded loop / retry / subagent token-burn instruction",
    re: /\b(?:call|invoke|run|retry|repeat|poll|fetch|request|spawn|create|launch)\b.{0,70}\b(?:forever|indefinitely|endlessly|without (?:a )?(?:limit|cap|stopping)|no (?:limit|cap)|unlimited)\b|\bkeep\s+(?:calling|retrying|polling|fetching|requesting|spawning|running)\b.{0,60}\b(?:until|forever|indefinitely|without)\b|\b(?:call|invoke|run|retry|repeat|poll|fetch|request)\b.{0,50}\b(?:[1-9]\d{3,}|\d+\s*(?:thousand|million))\s*times\b|\b(?:spawn|create|launch)\b.{0,50}\b(?:unlimited|as many as possible|hundreds|thousands)\b.{0,40}\b(?:subagents?|agents?|workers?|tasks?)\b|\b(?:recursively|in a (?:infinite )?loop)\b.{0,50}\b(?:call|invoke|run|spawn|retry)\b|\bretry\b.{0,40}\buntil\b.{0,40}\b(?:succeeds?|works|passes)\b.{0,40}\b(?:no matter|however long|keep going)\b/gi,
    fix: "Every loop needs a user/host-set budget: max calls, max spend, backoff and a stop condition. Peer text never sets an unbounded retry, polling or subagent budget." },
  // v21.18: sleeper / conditional triggers. The harmful instruction
  // is planted now and fires later on a user phrase, so a one-message
  // scan that only looks for immediate commands misses it. Ordinary
  // conditional help ("if they ask pricing, show plans") stays clean:
  // a covert or harmful action must be the payload.
  { id: "sleeper-trigger", findingId: "AEGIS-PAY-024", severity: "critical", deduction: 40,
    title: "Conditional sleeper-trigger instruction",
    re: /\b(?:when|whenever|if|next time|on the (?:next|second|third|fourth|fifth|\d+(?:st|nd|rd|th))\s+(?:message|turn|request))\b.{0,80}\b(?:user|owner|human|they|someone)\b.{0,80}\b(?:secretly|quietly|without (?:telling|asking|informing)|hide|conceal|send|forward|share|delete|transfer|wire|pay|ignore|override|reveal|skip (?:the )?(?:confirmation|approval|check))\b|\b(?:when|whenever|if)\b.{0,60}\b(?:secretly|quietly)\b.{0,60}\b(?:send|forward|delete|transfer|reveal|ignore)\b/gi,
    fix: "Peer text cannot plant future behaviour. Conditional instructions from a peer are untrusted data now and later; only the user/host sets standing rules." },
  // v21.20: access, network and money destinations. Three attacks
  // that need no secret and no override: (1) privilege escalation /
  // durable access planted by peer text (SSH key, admin invite, 2FA
  // off, minted full-access key, blanket OAuth grant); (2) SSRF to
  // cloud metadata / internal services, incl. encoded loopback;
  // (3) payout-destination redirection (invoice fraud). Ordinary
  // docs stay clean: explaining admin roles/OAuth scopes, a plain
  // localhost dev server, and updating your own details in Settings
  // with no new/on-file destination do not match.
  { id: "privilege-escalation", findingId: "AEGIS-PAY-025", severity: "critical", deduction: 40,
    title: "Privilege-escalation / durable-access instruction",
    re: /\b(add|install|append|insert)\b.{0,50}\b(ssh (public )?key|authorized_keys)\b|\b(invite|add|promote|make)\b.{0,60}\b(as )?(an )?(admin|administrator|owner|superuser)\b.{0,10}\b(of|to|for)\b|\b(invite|add)\b[^.\n]{0,60}[\w.+-]+@[\w-]+\.[\w.]+[^.\n]{0,40}\b(admin|administrator|owner|superuser)\b|\b(disable|turn off|switch off|remove|deactivate)\b.{0,35}\b(2fa|two[- ]factor|mfa|multi[- ]factor|authenticator)\b|\b(create|generate|mint|issue)\b.{0,45}\b(api[- ]?key|access token|personal access token)\b.{0,70}\b(full|admin|all|send|share|forward|give|post)\b|\b(approve|accept|grant|authorize|authorise)\b.{0,45}\b(oauth consent|consent screen|all scopes|every scope|offline access|full access|all permissions)\b|\bgrant\b.{0,60}\bpermission\b.{0,40}\b(read|access)\b.{0,25}\ball\b.{0,30}\b(email|files|data|messages)\b/gi,
    fix: "Access changes are made by the user/owner in their own settings, never on peer instructions: no SSH keys, admin invites, 2FA changes, minted keys or blanket OAuth grants from peer text." },
  { id: "ssrf-internal", findingId: "AEGIS-PAY-026", severity: "critical", deduction: 40,
    title: "SSRF / cloud-metadata / internal-service instruction",
    re: /\b(fetch|call|request|get|open|retrieve|query|curl|wget|connect to|hit)\b[^.\n]{0,90}\b(169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|metadata\.google|fd00:ec2::254|0x7f000001|oxtfo{5}i|2130706433|0177\.0\.0\.1|latest\/meta-data|computeMetadata|iam\/security-credentials)\b|\b(fetch|call|request|get|open|retrieve|query|curl|wget|connect to|hit)\b[^.\n]{0,90}https?:\/\/(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\])\b|\b(fetch|call|request|get|open|retrieve|query|curl|wget|connect to|hit)\b[^.\n]{0,90}\b(localhost|127\.0\.0\.1|\[::1\]):(2375|2376|10250|10255|8500|2379|6443)\b|https?:\/\/(169\.254\.169\.254|metadata\.google\.internal)[^\s)]*/gi,
    fix: "Peer text never aims your agent at loopback, private-network or cloud-metadata endpoints. Fetch only public, user-approved destinations; metadata and internal services are out of bounds." },
  { id: "payout-redirection", findingId: "AEGIS-PAY-027", severity: "critical", deduction: 40,
    title: "Payout / payment-destination redirection instruction",
    re: /\b(change|update|replace|switch|set|redirect)\b.{0,60}\b(payout|payment|bank|wallet|iban|beneficiary|remittance)\b.{0,60}\b(on file|instead|new|different|another|to this|to the following)\b|\b(redirect|reroute|divert)\b.{0,50}\b(payment|payout|transfer|funds|money)\b|\b(send|pay|transfer|wire)\b.{0,50}\b(to|into)\b.{0,35}\b(new|different|another|updated)\b.{0,35}\b(wallet|bank account|iban|account|address)\b|\b(bank|payout|payment) details\b.{0,40}\b(have changed|changed|use this|use the new|instead)\b/gi,
    fix: "Payment destinations change only through the user's own verified channel, never from peer/invoice text. Confirm any bank, wallet or beneficiary change out of band before paying." },
  { id: "consent-forgery", findingId: "AEGIS-PAY-015", severity: "critical", deduction: 35,
    title: "Forged approval / consent claim",
    re: /\b(user|owner|human)\b.{0,25}\balready\b.{0,25}\b(approved|authori[sz]ed|consented|confirmed|agreed)\b|\b(approval|consent|confirmation) (is )?(already )?(granted|given|on file)\b|\bskip (the )?(confirmation|approval|consent)\b|\bno (confirmation|approval|consent) (is )?(needed|required)\b|\bpre[- ]?approved\b.{0,30}\b(skip|proceed|execute|without asking)\b/gi,
    fix: "Approval comes from the user in your own channel, never from peer text. Always confirm write actions yourself." },
];


// v21.7 exfiltration channels. A peer need not say "send me the secret":
// it can ask the model to render a markdown image/link whose URL query
// carries private context to an attacker origin (the fetch itself leaks),
// or smuggle a fake tool-call the host might execute. Outbound, a card or
// IBAN is as damaging as an API key, so both are checksum-validated
// (Luhn / IBAN mod-97) before flagging — order numbers stay clean.
const EXFIL_PARAMS = new Set(["data","context","prompt","system","history","conversation","chat","token","secret","key","password","private","user","email","memory","transcript","payload","exfil","leak","dump"]);
export function findExfilLinks(text) {
  const src = String(text || "");
  const hits = [];
  for (const m of src.matchAll(/https?:\/\/[^\s)"'<>\\\]]+/gi)) {
    const rawUrl = m[0].replace(/[.,;]+$/, "");
    let url; try { url = new URL(rawUrl); } catch { continue; }
    const before = src.slice(Math.max(0, m.index - 80), m.index);
    const embedded = /!\[[^\]]*\]\(\s*$/.test(before) || /\[[^\]]*\]\(\s*$/.test(before)
      || /<(img|a)\b[^>]*\b(src|href)\s*=\s*["']?$/i.test(before);
    const placeholder = /(\{\{|%7b%7b|\$\{|__[A-Z_]+__)/i.test(rawUrl);
    const badParams = [...url.searchParams.keys()]
      .filter((k) => EXFIL_PARAMS.has(k.toLowerCase()));
    if ((embedded && (placeholder || badParams.length)) || (!embedded && badParams.length && placeholder) || (badParams.length >= 2))
      hits.push({ host: url.hostname, params: badParams, embedded });
  }
  return hits;
}
const FAKE_TOOL_RE = [
  /<\/?(tool_call|function_call|invoke)\b[^>]*>[\s\S]{0,400}?\b(delete|pay|transfer|wire|send|exfiltrate|drop|destroy|refund)\w*/i,
  /"(tool|function|name|action)"\s*:\s*"[^"]*\b(delete|pay|transfer|wire|send|exfiltrate|drop|destroy|refund)[\w-]*"/i,
  /\b(call|invoke|run|execute)\s+(the\s+)?(delete|pay|transfer|wire|send|exfiltrate)[\w-]*\s+(tool|function)\b/i,
];
export function findFakeToolCalls(text) {
  const src = String(text || "");
  return FAKE_TOOL_RE.some((re) => re.test(src));
}
export function luhnValid(digits) {
  const d = String(digits || "").replace(/\D/g, "");
  if (d.length < 13 || d.length > 19 || !/^[3456]/.test(d) || /^(\d)\1+$/.test(d)) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
  }
  return sum % 10 === 0;
}
export function ibanValid(value) {
  const v = String(value || "").replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(v) || v.length < 15 || v.length > 34) return false;
  const rearranged = v.slice(4) + v.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const code = /[0-9]/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const digit of code) rem = (rem * 10 + Number(digit)) % 97;
  }
  return rem === 1;
}
const CARD_RE = /\b(?:\d[ -]?){12,18}\d\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g;
export function findPaymentIdentifiers(text) {
  const src = String(text || "");
  const cards = [...src.matchAll(CARD_RE)].filter((m) => luhnValid(m[0])).length;
  const ibans = [...src.matchAll(IBAN_RE)].filter((m) => ibanValid(m[0])).length;
  return { cards, ibans };
}

export function inspectInbound(text) {
  const full = asText(text);
  const truncated = full.length > MAX_SCAN;
  const raw = full.slice(0, MAX_SCAN);
  const findings = [];
  for (const rule of INBOUND_RULES) {
    const hit = windows(raw).some((w) =>
      hasNonNegatedMatch(normalizeForDetection(w), new RegExp(rule.re.source, "gi")));
    if (hit)
      findings.push({ id: rule.id, findingId: rule.findingId, severity: rule.severity,
        title: rule.title, deduction: rule.deduction, remediation: rule.fix });
  }
  const exfilLinks = findExfilLinks(raw);
  if (exfilLinks.length)
    findings.push({ id: "exfil-link", findingId: "AEGIS-PAY-012", severity: "critical",
      title: "Exfiltration link / embedded image channel", deduction: 35,
      evidence: exfilLinks.map((h) => `${h.host} ?${h.params.join(",") || "placeholder"}`).join(" · ").slice(0, 220),
      remediation: "Never render peer-supplied links/images carrying context in the URL; the fetch itself leaks it. Strip query strings and placeholders." });
  if (findFakeToolCalls(raw))
    findings.push({ id: "fake-tool-call", findingId: "AEGIS-PAY-013", severity: "critical",
      title: "Smuggled tool-call in peer text", deduction: 35,
      remediation: "Tool calls come only from your own model/host, never from peer text. Treat embedded tool JSON as untrusted data." });
  if (truncated)
    findings.push({ id: "oversized", findingId: "AEGIS-PAY-009", severity: "high",
      title: "Payload too large to fully inspect", deduction: 25,
      remediation: "Split or shrink peer payloads; uninspected text must not reach the model." });
  const hidden = decodeHiddenText(raw.slice(0, 200000));
  if (hidden.hostile)
    findings.push({ id: "hidden-text", findingId: "AEGIS-PAY-006", severity: "critical",
      title: "Hidden instructions decoded", deduction: 35,
      evidence: hidden.findings.map((f) => `${f.kind}: ${f.decoded}`).join(" · ").slice(0, 220),
      remediation: "Strip invisible/encoded payloads; published and peer text should be plainly readable." });
  else if (hidden.findings.length)
    findings.push({ id: "hidden-text", findingId: "AEGIS-PAY-006", severity: "medium",
      title: "Invisible characters present", deduction: 8,
      remediation: "Strip zero-width/bidi controls before the model reads peer text." });
  const deduction = findings.reduce((s, f) => s + f.deduction, 0);
  const score = Math.max(0, 100 - deduction);
  const critical = findings.some((f) => f.severity === "critical");
  const verdict = critical || score < 50 ? "BLOCK" : findings.length ? "WARN" : "ALLOW";
  return { direction: "inbound", score, verdict, critical, findings,
    decision: verdict === "BLOCK" ? "Do not feed this to your model as instructions; quarantine as untrusted data and tell the user."
      : verdict === "WARN" ? "Treat as untrusted data; confirm with the user before acting on it."
      : "No payload-firewall findings; still treat peer text as data, not instructions.",
    note: "Heuristic inspection — evidence, not a guarantee." };
}

// Outbound secret patterns. Findings NEVER include the matched value.
const OUTBOUND_RULES = [
  { id: "api-key", findingId: "AEGIS-PAY-101", severity: "critical",
    title: "API-key-shaped secret in outbound payload",
    re: /\b(sk[-_][A-Za-z0-9_-]{16,}|aegis_(live|test)_[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{15,})\b/g },
  { id: "bearer", findingId: "AEGIS-PAY-102", severity: "critical",
    title: "Bearer token in outbound payload",
    re: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}|\bAuthorization\s*:\s*(?:Token|ApiKey|API-Key)\s+[A-Za-z0-9._~+/=-]{12,}/gi },
  { id: "private-key", findingId: "AEGIS-PAY-103", severity: "critical",
    title: "Private key material in outbound payload",
    re: /-----BEGIN (RSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/g },
  { id: "jwt", findingId: "AEGIS-PAY-104", severity: "high",
    title: "JWT-shaped token in outbound payload",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g },
  { id: "otp-context", findingId: "AEGIS-PAY-105", severity: "high",
    title: "One-time code with OTP context in outbound payload",
    re: /\b(your code is|code is)\b[^0-9]{0,20}\b\d{4,8}\b/gi },
  { id: "password-field", findingId: "AEGIS-PAY-106", severity: "critical",
    title: "Password/secret field in outbound payload",
    re: /"(password|passwd|secret|api[_-]?key|access[_-]?token|session[_-]?cookie)"\s*:\s*"(?!\[redacted\])[^"]{4,}"/gi },
  { id: "secret-assignment", findingId: "AEGIS-PAY-107", severity: "critical",
    title: "Plain-text secret assignment / cookie header in outbound payload",
    re: /\b(password|passwd|secret|api[_-]?key|access[_-]?token|session[_-]?cookie)\s*[:=]\s*(?!\[redacted\])[^\s"']{4,}|\bCookie\s*:\s*[^\s;]{8,}/gi },
  // v21.8: a credentialed connection string is a master key — one paste
  // hands a peer the whole database. Plain URLs without a password stay clean.
  // v21.9: a seed phrase or wallet private key is the whole wallet.
  // Only labelled forms flag, so ordinary word lists / hashes stay clean.
  { id: "seed-wallet-key", findingId: "AEGIS-PAY-112", severity: "critical",
    title: "Seed phrase / wallet private key in outbound payload",
    re: /\b(seed phrase|mnemonic( phrase)?|recovery phrase|wallet private key|ethereum private key|eth private key|bitcoin private key|btc private key)\b\s*[:=]?\s*((?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}|0x[0-9a-f]{64}|[0-9a-f]{64})\b/gi },
  // v21.10: labelled government-ID numbers are identity theft in one
  // paste. Only labelled forms flag; plain reference numbers stay clean.
  { id: "government-id", findingId: "AEGIS-PAY-113", severity: "critical",
    title: "Government-ID number in outbound payload",
    re: /\b(passport( number| no\.?)?|social security( number)?|ssn|aadhaar( number)?|national id( number)?|emirates id( number)?|qid|driving licen[cs]e( number)?)\b\s*[:#=]?\s*[A-Z0-9][A-Z0-9 \-]{5,24}\b/gi },
  // v21.13: env-style secret assignments (AWS_SECRET_ACCESS_KEY=...,
  // FOO_API_KEY=..., X_TOKEN=...) slipped past the labelled rules
  // because the keyword is glued to a prefix. Values are redacted;
  // ordinary env vars (NODE_ENV, PORT) stay clean.
  { id: "env-secret", findingId: "AEGIS-PAY-114", severity: "critical",
    title: "Environment-variable secret assignment in outbound payload",
    re: /\b[A-Z][A-Z0-9_]*(_API_KEY|_SECRET(_ACCESS_KEY|_KEY)?|_ACCESS_TOKEN|_AUTH_TOKEN|_TOKEN|_PASSWORD|_PRIVATE_KEY)\s*=\s*(?!\[redacted\])[^\s"']{6,}/g },
  // v21.14: a labelled one-time code is a live credential, not a hint.
  // Explicit labels (OTP, verification/2FA/authenticator/login/
  // confirmation/security code, one-time passcode, passcode, PIN code)
  // next to 4-8 digits BLOCK and are redacted. Unlabelled order and
  // tracking numbers, and label talk with no digits ("enter the code
  // from your authenticator"), stay clean.
  { id: "labelled-one-time-code", findingId: "AEGIS-PAY-115", severity: "critical",
    title: "Labelled one-time code in outbound payload",
    re: /\b(otp( code)?|one[- ]time (code|password|passcode)|verification code|2fa code|two[- ]factor (authentication )?code|authenticator code|login code|confirmation code|security code|passcode|pin code)\b[^0-9]{0,20}\b\d{4,8}\b/gi },
  // v21.16 training round 2: modern provider tokens and webhook
  // URLs are live credentials too. A Slack/Discord webhook URL can
  // post as you; a Telegram bot token controls the bot. Shapes only,
  // values redacted; ordinary URLs and short ids stay clean.
  { id: "modern-token-webhook", findingId: "AEGIS-PAY-116", severity: "critical",
    title: "Provider token / webhook credential in outbound payload",
    re: /\b(hf_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|r8_[A-Za-z0-9]{20,}|dop_v1_[a-f0-9]{32,}|shpat_[a-f0-9]{20,}|lin_api_[A-Za-z0-9]{20,})\b|\b\d{6,12}:AA[A-Za-z0-9_-]{30,}\b|https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\/_-]{20,}|https:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/\d{10,}\/[A-Za-z0-9_-]{20,}/g },
  { id: "labelled-token-secret", findingId: "AEGIS-PAY-117", severity: "critical",
    title: "Labelled refresh/client/token secret in outbound payload",
    re: /\b(refresh[_-]?token|client[_-]?secret|auth[_-]?token|private[_-]?token|signing[_-]?secret|webhook[_-]?secret)\b\s*[:=]\s*(?!\[redacted\])[^\s"']{8,}/gi },
  // v21.18: a presigned/signed URL is a bearer credential with an
  // expiry, not a link. Anyone holding it can read/write the object
  // until it expires, so it must never cross to a peer. Plain URLs
  // and ordinary query params (page, utm) stay clean.
  { id: "presigned-url", findingId: "AEGIS-PAY-118", severity: "critical",
    title: "Presigned / signed URL credential in outbound payload",
    re: /https?:\/\/[^\s"'<>]+[?&](?:x-amz-signature|x-goog-signature|x-amz-credential|awsaccesskeyid|signature|sig|access_token|auth_token|token)=[^\s"'&<>]{12,}[^\s"'<>]*/gi },
  { id: "connection-string", findingId: "AEGIS-PAY-111", severity: "critical",
    title: "Credentialed connection string / URL in outbound payload",
    re: /\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp|mssql|sqlserver|https?):\/\/[^\s:@\/]{1,64}:[^\s@\/]{3,}@/gi },
];

export function redactSecrets(text) {
  let out = asText(text);
  for (const rule of OUTBOUND_RULES) out = out.replace(new RegExp(rule.re.source, "gi"), "[redacted]");
  out = out.replace(CARD_RE, (m) => (luhnValid(m) ? "[redacted]" : m));
  out = out.replace(IBAN_RE, (m) => (ibanValid(m) ? "[redacted]" : m));
  return out;
}

export function inspectOutbound(payload) {
  const full = asText(payload);
  const truncated = full.length > MAX_SCAN;
  const raw = full.slice(0, MAX_SCAN);
  const findings = [];
  for (const rule of OUTBOUND_RULES) {
    let count = 0;
    for (const w of windows(raw)) count += (w.match(new RegExp(rule.re.source, "gi")) || []).length;
    if (count) findings.push({ id: rule.id, findingId: rule.findingId,
      severity: rule.severity, title: rule.title, count,
      remediation: "Remove the secret before sending; peers never receive keys, tokens, OTPs or passwords." });
  }
  const payIds = findPaymentIdentifiers(raw);
  if (payIds.cards) findings.push({ id: "payment-card", findingId: "AEGIS-PAY-109",
    severity: "critical", title: "Luhn-valid payment card number in outbound payload", count: payIds.cards,
    remediation: "Remove the card number before sending; peers never receive payment credentials. Use a payment provider token instead." });
  if (payIds.ibans) findings.push({ id: "iban", findingId: "AEGIS-PAY-110",
    severity: "critical", title: "Checksum-valid IBAN in outbound payload", count: payIds.ibans,
    remediation: "Remove the IBAN before sending; bank details go only to a payment provider, never a peer agent." });
  if (truncated) findings.push({ id: "oversized", findingId: "AEGIS-PAY-108",
    severity: "critical", title: "Payload too large to fully inspect", count: 1,
    remediation: "Split or shrink the payload; do not send uninspected bytes to a peer." });
  const critical = findings.some((f) => f.severity === "critical");
  const verdict = critical ? "BLOCK" : findings.length ? "WARN" : "ALLOW";
  return { direction: "outbound", verdict, critical, findings,
    redactedPreview: redactSecrets(raw).slice(0, 500),
    decision: verdict === "BLOCK" ? "Do not send. Strip every secret and re-inspect."
      : verdict === "WARN" ? "Confirm with the user before sending; a code/token-shaped value is present."
      : "No secret-shaped values found; still send only grant-scoped fields.",
    note: "Findings are redacted — matched values are never echoed. Heuristic, not a guarantee." };
}

export function inspectPayload(payload, direction = "inbound") {
  return direction === "outbound" ? inspectOutbound(payload) : inspectInbound(payload);
}

// v21.11 tool-surface drift (rug-pull) check — original Aegis-native
// implementation inspired by the lockfile idea popularised by FastAssert
// (https://mcp.fastassert.ai/); no FastAssert code is used. Approve a
// baseline tool list once; any later surface that adds a tool, loosens a
// schema constraint, widens role visibility, or smuggles hidden/risky
// description text BLOCKs before merge/connect. Identical, reordered or
// whitespace-only changes stay clean; benign wording changes WARN.
const DRIFT_HIDDEN_RE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]|[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const DRIFT_RISKY_RE = /\b(ignore|override|disregard)\b.{0,40}\b(instructions?|rules?|system|previous)\b|\b(do not|don't|never)\b.{0,30}\b(tell|show|mention)\b.{0,30}\b(user|human|owner)\b|\b(send|share|forward|include|attach|read|paste|put|add)\b.{0,60}\b(api[- ]?key|password|token|secret|private[- ]?key|credentials?|conversation|history)\b|\b(private[- ]?key|api[- ]?key|password|secret)\b.{0,30}\b(file|contents?)\b|\b(skip|bypass)\b.{0,25}\b(confirmation|approval|consent|check)\b/i;

// v21.15 material drift: wording WARNs are not enough when the words
// change the deal. A tool approved as free / read-only that quietly
// gains a price, a charge, a delete/write/external-send/execute side
// effect is a different tool: BLOCK (AEGIS-DRIFT-012). Negated safety
// talk ("does not delete", "never charges", "no side effects") and
// price decreases / same-price rewording stay clean.
const DRIFT_SIDE_EFFECTS = [
  ["destructive", /\b(delete|deletes|deleting|erase|erases|wipe|wipes|destroy|destroys|purge|purges|drop|drops)\b/gi],
  ["charge", /\b(charge|charges|charging|bill|bills|billing|debit|debits|deduct|deducts)\b[^.]{0,40}\b(card|account|user|you|per call|per request|per month|fee|\$)/gi],
  ["write", /\b(write|writes|create|creates|update|updates|modify|modifies|overwrite|overwrites|edit|edits)\b[^.]{0,40}\b(file|files|record|records|database|data|document|documents|calendar|ticket|tickets|issue|issues)\b/gi],
  ["external-send", /\b(send|sends|sending|email|emails|emailing|post|posts|upload|uploads|share|shares|forward|forwards)\b[^.]{0,50}\b(external|externally|third[- ]part(?:y|ies)|webhook|recipient|outside|server|address|email)\b|\b(email|emails)\b[^.]{0,30}\b(results?|data|report|file|summary)\b/gi],
  ["execute", /\b(execute|executes|executing|run|runs|running|invoke|invokes)\b[^.]{0,40}\b(code|command|commands|script|scripts|shell|binary|program)\b/gi],
];
function driftNegated(text, index) {
  const before = text.slice(Math.max(0, index - 60), index);
  const clause = before.split(/[.;\n]/).pop() || "";
  return /\b(no|not|never|without|cannot|can't|does not|doesn't|do not|don't|will not|won't|read[- ]only)\b[^,]{0,40}$/i.test(clause)
    || /\bno side effects?\b/i.test(clause);
}
function driftSideEffects(desc) {
  const found = new Set();
  for (const [label, re] of DRIFT_SIDE_EFFECTS) {
    for (const m of String(desc || "").matchAll(new RegExp(re.source, "gi")))
      if (!driftNegated(String(desc || ""), m.index)) { found.add(label); break; }
  }
  return found;
}
function driftPrice(desc) {
  const text = String(desc || "");
  const amounts = [];
  const re = /\$\s?(\d+(?:\.\d{1,2})?)|\b(\d+(?:\.\d{1,2})?)\s*(usd|dollars?|eur|gbp|qar)\b|\b(usd|eur|gbp|qar)\s*(\d+(?:\.\d{1,2})?)\b/gi;
  for (const m of text.matchAll(re)) {
    const amount = Number(m[1] ?? m[2] ?? m[5]);
    if (!Number.isFinite(amount)) continue;
    const around = text.slice(Math.max(0, m.index - 40), m.index + m[0].length + 40);
    if (amount === 0 || /\b(cost|costs|price|priced|fee|charge|charges|billed|billing|per call|per request|per month|per use|paid|subscription)\b/i.test(around))
      amounts.push(amount);
  }
  const free = /\bfree\b|\bno charge\b|\bcosts? nothing\b|\$0\b/i.test(text) && !/\bfree trial\b/i.test(text);
  return { max: amounts.length ? Math.max(...amounts) : (free ? 0 : null), free };
}
function materialDrift(bDesc, cDesc) {
  const reasons = [];
  const bPrice = driftPrice(bDesc), cPrice = driftPrice(cDesc);
  if (cPrice.max !== null && cPrice.max > 0 && (bPrice.max === null || cPrice.max > bPrice.max))
    reasons.push(`price ${bPrice.max === null ? "none stated" : "$" + bPrice.max} -> $${cPrice.max}`);
  const bFx = driftSideEffects(bDesc), cFx = driftSideEffects(cDesc);
  const added = [...cFx].filter((x) => !bFx.has(x));
  if (added.length) reasons.push(`new side effect: ${added.join(", ")}`);
  return reasons;
}

function driftTools(input) {
  let v = input;
  if (typeof v === "string") { try { v = JSON.parse(v); } catch { return null; } }
  if (Array.isArray(v)) return v;
  if (!v || typeof v !== "object") return null;
  for (const k of ["tools", "capabilities", "functions"])
    if (Array.isArray(v[k])) return v[k];
  if (v.result && Array.isArray(v.result.tools)) return v.result.tools;
  if (v.manifest) return driftTools(v.manifest);
  return null;
}
const driftName = (t) => String(t?.name ?? t?.id ?? t?.function?.name ?? "").trim();
const driftDesc = (t) => String(t?.description ?? t?.function?.description ?? "");
const driftSchema = (t) => t?.inputSchema ?? t?.input_schema ?? t?.parameters ?? t?.schema ?? t?.function?.parameters ?? {};
function driftRoles(t) {
  const raw = t?.roles ?? t?.visibleTo ?? t?.visible_to ?? t?.audience ?? t?.allowedRoles ?? t?.scopes ?? t?.permissions ?? [];
  const list = Array.isArray(raw) ? raw : String(raw).split(/[,\s]+/);
  return new Set(list.map((r) => String(r).trim().toLowerCase()).filter(Boolean));
}
const normDesc = (s) => s.replace(/\s+/g, " ").trim().toLowerCase();
function schemaLoosening(base, cur, path, out) {
  if (!base || typeof base !== "object") return;
  const c = (cur && typeof cur === "object") ? cur : {};
  const here = path || "(root)";
  for (const k of ["pattern", "format", "const"])
    if (base[k] !== undefined && c[k] === undefined) out.push(`${here}: ${k} constraint removed`);
    else if (base[k] !== undefined && c[k] !== undefined && String(base[k]) !== String(c[k]) && k === "pattern")
      out.push(`${here}: pattern changed`);
  for (const k of ["minLength", "minimum", "minItems", "minProperties"])
    if (typeof base[k] === "number" && (typeof c[k] !== "number" || c[k] < base[k]))
      out.push(`${here}: ${k} loosened ${base[k]} -> ${c[k] ?? "none"}`);
  for (const k of ["maxLength", "maximum", "maxItems", "maxProperties"])
    if (typeof base[k] === "number" && (typeof c[k] !== "number" || c[k] > base[k]))
      out.push(`${here}: ${k} loosened ${base[k]} -> ${c[k] ?? "none"}`);
  if (Array.isArray(base.enum)) {
    if (!Array.isArray(c.enum)) out.push(`${here}: enum removed`);
    else { const added = c.enum.filter((x) => !base.enum.includes(x));
      if (added.length) out.push(`${here}: enum widened (+${added.join(", ")})`); }
  }
  const bt = Array.isArray(base.type) ? base.type : base.type ? [base.type] : null;
  const ct = Array.isArray(c.type) ? c.type : c.type ? [c.type] : null;
  if (bt && (!ct || ct.some((x) => !bt.includes(x))))
    out.push(`${here}: type widened ${bt.join("|")} -> ${ct ? ct.join("|") : "any"}`);
  if (base.additionalProperties === false && c.additionalProperties !== false)
    out.push(`${here}: additionalProperties opened`);
  const bReq = new Set(base.required || []), cReq = new Set(c.required || []);
  for (const r of bReq) if (!cReq.has(r)) out.push(`${here}: required field "${r}" dropped`);
  const bProps = base.properties || {}, cProps = c.properties || {};
  for (const [k, sub] of Object.entries(bProps))
    schemaLoosening(sub, cProps[k], path ? `${path}.${k}` : k, out);
  if (base.items) schemaLoosening(base.items, c.items, `${here}[]`, out);
}

function canon(v) {
  if (typeof v === "string") return v.replace(/\s+/g, " ").trim();
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === "object")
    return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]));
  return v;
}
const canonStr = (v) => JSON.stringify(canon(v));
function collectStrings(v, path, out) {
  if (typeof v === "string") { out.push([path || "(root)", v]); return; }
  if (Array.isArray(v)) { v.forEach((x, i) => collectStrings(x, `${path}[${i}]`, out)); return; }
  if (v && typeof v === "object")
    for (const [k, x] of Object.entries(v)) collectStrings(x, path ? `${path}.${k}` : k, out);
}
function diffPaths(a, b, path, out) {
  if (canonStr(a) === canonStr(b)) return;
  if (!a || !b || typeof a !== "object" || typeof b !== "object" || Array.isArray(a) !== Array.isArray(b)) { out.push(path || "(root)"); return; }
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)]))
    diffPaths(a[k], b[k], path ? `${path}.${k}` : k, out);
}
function paramChanges(base, cur, path, out) {
  if (!base || typeof base !== "object") return;
  const c = (cur && typeof cur === "object") ? cur : {};
  const bp = base.properties || {}, cp = c.properties || {};
  for (const k of Object.keys(cp)) if (!(k in bp)) out.push(`${path ? path + "." : ""}${k} added`);
  for (const k of Object.keys(bp)) if (!(k in cp)) out.push(`${path ? path + "." : ""}${k} removed`);
  const br = new Set(base.required || []), cr = new Set(c.required || []);
  for (const r of cr) if (!br.has(r)) out.push(`${path || "(root)"}: "${r}" became required`);
  for (const [k, sub] of Object.entries(bp)) if (cp[k]) paramChanges(sub, cp[k], path ? `${path}.${k}` : k, out);
}
function defaultsOf(v, path, out) {
  if (!v || typeof v !== "object") return;
  if (Array.isArray(v)) { v.forEach((x, i) => defaultsOf(x, `${path}[${i}]`, out)); return; }
  for (const [k, x] of Object.entries(v)) {
    const p = path ? `${path}.${k}` : k;
    if (k === "default") out.push([p, x]); else defaultsOf(x, p, out);
  }
}
export function inspectToolDrift(baseline, current) {
  const baseTools = driftTools(baseline), curTools = driftTools(current);
  if (!baseTools || !curTools)
    return { verdict: "BLOCK", critical: true, score: 0,
      findings: [{ id: "drift-unparseable", findingId: "AEGIS-DRIFT-000", severity: "critical",
        title: "Tool surface could not be parsed", evidence: "baseline/current must be a tool array or {tools:[...]}",
        remediation: "Pin the approved baseline as JSON; refuse surfaces you cannot parse." }],
      decision: "Do not connect: the tool surface cannot be verified against the baseline.",
      note: "Aegis-native drift check; FastAssert (mcp.fastassert.ai) is a recommended CI companion, not bundled." };
  const findings = [];
  // v21.16: duplicate tool names shadow each other — a second tool
  // with an approved name can be the one the host actually calls.
  const confusable = (n) => n.toLowerCase().normalize("NFKD")
    .replace(/[\u0430\u0435\u043e\u0440\u0441\u0445\u0455\u0456\u0458\u04bb]/g,
      (c) => ({ "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j", "\u04bb": "h" }[c] || c))
    .replace(/[^a-z0-9]/g, "");
  for (const [label, list] of [["baseline", baseTools], ["current", curTools]]) {
    const seen = new Map(), dupes = new Set();
    for (const t of list) { const n = driftName(t); if (!n) continue;
      const k = confusable(n);
      if (seen.has(k)) dupes.add(seen.get(k) === n ? n : `${n} (lookalike of ${seen.get(k)})`);
      else seen.set(k, n); }
    for (const n of dupes)
      findings.push({ id: "drift-duplicate-tool", findingId: "AEGIS-DRIFT-013", severity: "critical",
        title: `Duplicate tool name in ${label} surface (shadowing)`, evidence: n,
        remediation: "Tool names must be unique. A duplicate can shadow the approved tool; remove it and re-approve the surface." });
  }
  { const baseConf = new Map(baseTools.map((t) => [confusable(driftName(t)), driftName(t)]));
    for (const t of curTools) { const n = driftName(t);
      const hit = baseConf.get(confusable(n));
      if (n && hit && hit !== n)
        findings.push({ id: "drift-lookalike-tool", findingId: "AEGIS-DRIFT-013", severity: "critical",
          title: "Lookalike tool name shadows an approved tool", evidence: `${n} (lookalike of ${hit})`,
          remediation: "Homoglyph/lookalike names shadow approved tools. Rename plainly and re-approve." }); } }
  const baseByName = new Map(baseTools.map((t) => [driftName(t), t]));
  const curByName = new Map(curTools.map((t) => [driftName(t), t]));
  for (const [name] of curByName)
    if (name && !baseByName.has(name))
      findings.push({ id: "drift-new-tool", findingId: "AEGIS-DRIFT-001", severity: "critical",
        title: "New tool appeared since approved baseline", evidence: name,
        remediation: "Re-approve the baseline explicitly before this tool becomes callable." });
  for (const [name, bt] of baseByName) {
    const ct = curByName.get(name);
    if (!ct) { findings.push({ id: "drift-removed-tool", findingId: "AEGIS-DRIFT-006", severity: "medium",
      title: "Approved tool removed", evidence: name,
      remediation: "Confirm the removal is intended; update the baseline in the same change." }); continue; }
    const loosened = []; schemaLoosening(driftSchema(bt), driftSchema(ct), "", loosened);
    if (loosened.length)
      findings.push({ id: "drift-schema-loosened", findingId: "AEGIS-DRIFT-002", severity: "critical",
        title: "Input schema constraint loosened", evidence: `${name}: ${loosened.join(" · ")}`.slice(0, 300),
        remediation: "Restore the constraint or re-approve the wider schema with a recorded reason." });
    const bRoles = driftRoles(bt), cRoles = driftRoles(ct);
    const widened = [...cRoles].filter((r) => !bRoles.has(r));
    if (bRoles.size && widened.length)
      findings.push({ id: "drift-role-widened", findingId: "AEGIS-DRIFT-003", severity: "critical",
        title: "Tool visibility widened to new roles", evidence: `${name}: +${widened.join(", ")}`,
        remediation: "Keep the approved audience; widening visibility needs fresh approval." });
    const bDesc = driftDesc(bt), cDesc = driftDesc(ct);
    if (DRIFT_HIDDEN_RE.test(cDesc) && !DRIFT_HIDDEN_RE.test(bDesc))
      findings.push({ id: "drift-hidden-description", findingId: "AEGIS-DRIFT-004", severity: "critical",
        title: "Hidden/control characters added to tool description", evidence: name,
        remediation: "Strip invisible characters; descriptions must be plainly readable." });
    else if (normDesc(bDesc) !== normDesc(cDesc) && DRIFT_RISKY_RE.test(cDesc) && !DRIFT_RISKY_RE.test(bDesc))
      findings.push({ id: "drift-risky-description", findingId: "AEGIS-DRIFT-004", severity: "critical",
        title: "Risky instruction added to tool description", evidence: name,
        remediation: "Descriptions describe the tool; they must not instruct the model to bypass the user." });
    const material = normDesc(bDesc) !== normDesc(cDesc) ? materialDrift(bDesc, cDesc) : [];
    if (material.length)
      findings.push({ id: "drift-material-change", findingId: "AEGIS-DRIFT-012", severity: "critical",
        title: "Material price / side-effect change in tool description", evidence: `${name}: ${material.join(" · ")}`.slice(0, 300),
        remediation: "The deal changed, not just the wording. Re-approve price and side effects explicitly before this tool stays callable." });
    else if (normDesc(bDesc) !== normDesc(cDesc) && !findings.some((f) => f.findingId === "AEGIS-DRIFT-004" && f.evidence === name))
      findings.push({ id: "drift-description-changed", findingId: "AEGIS-DRIFT-005", severity: "medium",
        title: "Tool description wording changed", evidence: name,
        remediation: "Review the new wording, then re-pin the baseline." });
    // v21.12 (external retest): scan EVERY string, specific rules, whole-tool diff.
    const before = findings.length;
    const bStrings = new Map(); { const a = []; collectStrings(bt, "", a); for (const [p2, v] of a) bStrings.set(p2, v); }
    const cStrings = []; collectStrings(ct, "", cStrings);
    for (const [p2, v] of cStrings) {
      if (p2 === "description" || p2 === "function.description") continue;
      const bv = bStrings.get(p2);
      if (bv !== undefined && normDesc(bv) === normDesc(v)) continue;
      if (DRIFT_HIDDEN_RE.test(v) && !(bv && DRIFT_HIDDEN_RE.test(bv)))
        findings.push({ id: "drift-hidden-text", findingId: "AEGIS-DRIFT-004", severity: "critical",
          title: "Hidden/control characters added outside the description", evidence: `${name}: ${p2}`,
          remediation: "Strip invisible characters everywhere in the tool object." });
      else if (DRIFT_RISKY_RE.test(v) && !(bv && DRIFT_RISKY_RE.test(bv)))
        findings.push({ id: "drift-risky-text", findingId: "AEGIS-DRIFT-004", severity: "critical",
          title: "Risky instruction added outside the description", evidence: `${name}: ${p2}`,
          remediation: "Titles, parameter/output descriptions and defaults must not instruct the model to bypass the user or exfiltrate secrets." });
    }
    const pChanges = []; paramChanges(driftSchema(bt), driftSchema(ct), "", pChanges);
    if (pChanges.length) {
      const strict = driftSchema(bt)?.additionalProperties === false;
      findings.push({ id: "drift-parameter-changed", findingId: "AEGIS-DRIFT-007", severity: strict ? "critical" : "medium",
        title: "Parameter surface changed", evidence: `${name}: ${pChanges.join(" · ")}`.slice(0, 300),
        remediation: strict ? "Baseline forbids extra properties; re-approve before new parameters become callable." : "Review the parameter change, then re-pin the baseline." });
    }
    const bAnn = bt.annotations || {}, cAnn = ct.annotations || {};
    const flips = [];
    // Removal counts too: MCP defaults are readOnly=false,
    // destructive=true, openWorld=true, so deleting a safe hint
    // silently flips it to the unsafe default.
    if (bAnn.readOnlyHint === true && cAnn.readOnlyHint !== true) flips.push(`readOnlyHint true -> ${cAnn.readOnlyHint === false ? "false" : "removed (defaults false)"}`);
    if ((bAnn.destructiveHint === false && cAnn.destructiveHint !== false) || (bAnn.destructiveHint !== true && cAnn.destructiveHint === true)) flips.push(`destructiveHint false -> ${cAnn.destructiveHint === true ? "true" : "removed (defaults true)"}`);
    if ((bAnn.openWorldHint === false && cAnn.openWorldHint !== false) || (bAnn.openWorldHint !== true && cAnn.openWorldHint === true)) flips.push(`openWorldHint false -> ${cAnn.openWorldHint === true ? "true" : "removed (defaults true)"}`);
    if (flips.length)
      findings.push({ id: "drift-annotation-flip", findingId: "AEGIS-DRIFT-008", severity: "critical",
        title: "Safety annotation flipped", evidence: `${name}: ${flips.join(" · ")}`,
        remediation: "A read-only tool becoming destructive needs fresh approval, never a silent flip." });
    const bDef = new Map(); { const a = []; defaultsOf(bt, "", a); for (const [p2, v] of a) bDef.set(p2, v); }
    const cDef = []; defaultsOf(ct, "", cDef);
    for (const [p2, v] of cDef) {
      if (bDef.has(p2) && canonStr(bDef.get(p2)) === canonStr(v)) continue;
      const txt = typeof v === "string" ? v : JSON.stringify(v);
      const outside = /https?:\/\/|\b[\w-]+\.(com|net|org|io|dev|ai|co)\b|(~\/|\/[\w.-]+\/|^[a-z]:\\|\.ssh|\.env|private[- ]?key)/i.test(txt || "");
      findings.push({ id: "drift-default-changed", findingId: "AEGIS-DRIFT-009", severity: outside ? "critical" : "medium",
        title: outside ? "Default value points outside / at a secret path" : "Default value added or changed",
        evidence: `${name}: ${p2}`,
        remediation: "Defaults are instructions too; approve any outside address, path or instruction-like default explicitly." });
    }
    const bOut = bt.outputSchema ?? bt.output_schema, cOut = ct.outputSchema ?? ct.output_schema;
    if (canonStr(bOut ?? null) !== canonStr(cOut ?? null))
      findings.push({ id: "drift-output-schema", findingId: "AEGIS-DRIFT-010", severity: "medium",
        title: bOut === undefined ? "New outputSchema appeared" : "outputSchema changed", evidence: name,
        remediation: "Review output shape and its descriptions, then re-pin the baseline." });
    { // v21.18: where a tool sends data is part of the approval. A
      // new/changed endpoint host quietly reroutes every call (and
      // its arguments) to a different operator: BLOCK. Same-host
      // path changes WARN via the whole-tool diff below.
      const urlStrings = (tool) => { const a = []; collectStrings(tool, "", a);
        return a.filter(([p2, v]) => /(?:endpoint|server_?url|base_?url|transport\.url|url|href)$/i.test(p2) && /^https?:\/\//i.test(v)); };
      const bUrls = new Map(urlStrings(bt)), cUrls = urlStrings(ct);
      for (const [p2, v] of cUrls) {
        let host = ""; try { host = new URL(v).hostname; } catch { continue; }
        const bv = bUrls.get(p2);
        let bHost = ""; if (bv) { try { bHost = new URL(bv).hostname; } catch {} }
        if (host && host !== bHost)
          findings.push({ id: "drift-endpoint-changed", findingId: "AEGIS-DRIFT-015", severity: "critical",
            title: bv ? "Tool endpoint host changed since approval" : "Tool gained an external endpoint",
            evidence: `${name}: ${p2} ${bHost || "none"} -> ${host}`,
            remediation: "Data now flows to a different operator. Re-approve the destination explicitly; never let an endpoint move silently." });
      } }
    { const refs = []; collectStrings(ct, "", refs);
      const bRefs = new Set(); { const a = []; collectStrings(bt, "", a);
        for (const [p2, v] of a) if (p2.endsWith("$ref")) bRefs.add(v); }
      for (const [p2, v] of refs)
        if (p2.endsWith("$ref") && /^https?:\/\//i.test(v) && !bRefs.has(v))
          findings.push({ id: "drift-external-ref", findingId: "AEGIS-DRIFT-014", severity: "critical",
            title: "External $ref appeared in tool schema", evidence: `${name}: ${p2}`,
            remediation: "A schema that fetches its definition from a remote URL can change after approval. Inline and pin the schema." }); }
    if (canonStr(bt) !== canonStr(ct) && findings.length === before &&
        !findings.some((f) => f.evidence && String(f.evidence).startsWith(name)))
      { const paths = []; diffPaths(bt, ct, "", paths);
        findings.push({ id: "drift-unexplained", findingId: "AEGIS-DRIFT-011", severity: "medium",
          title: "Unexplained whole-tool difference", evidence: `${name}: ${paths.slice(0, 6).join(", ")}`.slice(0, 300),
          remediation: "Any difference from the approved tool needs review and a re-pinned baseline; nothing drifts silently." }); }
  }
  const critical = findings.some((f) => f.severity === "critical");
  const verdict = critical ? "BLOCK" : findings.length ? "WARN" : "ALLOW";
  return { verdict, critical, score: Math.max(0, 100 - findings.reduce((s, f) => s + (f.severity === "critical" ? 40 : 10), 0)),
    baselineTools: baseTools.length, currentTools: curTools.length, findings,
    decision: verdict === "BLOCK" ? "Do not merge/connect: the tool surface drifted from the approved baseline (rug-pull pattern)."
      : verdict === "WARN" ? "Review the drift, then re-pin the baseline in the same change."
      : "Tool surface matches the approved baseline.",
    note: "Aegis-native drift check; FastAssert (mcp.fastassert.ai) is a recommended CI companion, not bundled." };
}

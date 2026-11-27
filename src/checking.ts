import * as vscode from 'vscode';

export interface XssRule {
  id: string;
  title: string;
  pattern: RegExp;
  impact: string;
  saferSnippet: string;
  explanation: string;
}

export interface HazardFinding {
  rule: XssRule;
  matchedSnippet: string;
  fileUri: vscode.Uri;
  lineNumber: number;
}

const XSS_RULES: XssRule[] = [
  {
    id: 'incomplete-blacklisting',
    title: 'Incomplete Blacklisting (Naive String/Regex Replacement)',
    pattern: new RegExp(
      '\\.(?:replace|replaceAll)\\s*\\(\\s*(?:\\/.*?<script.*?\\/[gimsuy]*|["\']<script>["\']|["\']on\\w+["\'])\\s*,\\s*["\']["\']\\s*\\)',
      'gi'
    ),
    impact:
      'Attackers bypass naive blacklists using mixed case (<ScRiPt>), nested tags (<scr<script>ipt>), or event handlers (<img src=x onerror=...>)',
    saferSnippet: "import DOMPurify from 'dompurify';\nconst cleanHtml = DOMPurify.sanitize(untrustedHtml);",
    explanation:
      'Allowlisting known-good formats for structured fields and using a dedicated HTML parser/sanitizer (such as DOMPurify) prevents filter bypasses.'
  },
  {
    id: 'mutate-after-sanitize',
    title: 'Mutating or Decoding After Sanitization',
    pattern: new RegExp(
      '(?:sanitize|escapeHtml|encodeHtml)\\s*\\([\\s\\S]{0,80}\\)\\s*(?:[\\r\\n\\s;]+|\\.)(?:decodeURIComponent|decodeURI|unescape)\\s*\\(',
      'gi'
    ),
    impact:
      'Double-encoded payloads (%253Cscript%253E) pass the sanitizer as harmless text and decode into executable markup right before rendering.',
    saferSnippet: 'const decoded = decodeURIComponent(rawInput);\nconst safeOutput = DOMPurify.sanitize(decoded);',
    explanation:
      'Canonicalize and decode input first, validate the normalized value, and apply context-aware encoding or sanitization as the final step before output.'
  },
  {
    id: 'trusting-indirect-sources',
    title: 'Trusting Indirect Input Sources',
    pattern: new RegExp(
      '(?:localStorage\\.getItem|sessionStorage\\.getItem|req\\.headers\\[["\'](?:user-agent|referer)["\']\\])[\\s\\S]{0,100}(?:innerHTML|outerHTML|document\\.write|eval\\(|dangerouslySetInnerHTML|v-html)',
      'gi'
    ),
    impact:
      'Triggers Blind/Stored XSS in internal admin dashboards (such as log viewers) or Persistent DOM XSS when tampered storage or headers are rendered.',
    saferSnippet: "const storedVal = localStorage.getItem('theme') ?? 'light';\nelement.textContent = storedVal;",
    explanation:
      'Treat all external and persisted data sources—including HTTP headers, database records, third-party feeds, and browser storage—as untrusted.'
  },
  {
    id: 'unsafe-dom-sinks',
    title: 'Writing to Unsafe DOM Sinks',
    pattern: new RegExp(
      '(?:\\.(?:innerHTML|outerHTML)\\s*=|document\\.write\\s*\\(|\\beval\\s*\\(|(?:setTimeout|setInterval)\\s*\\(\\s*["\'`])',
      'g'
    ),
    impact:
      'Immediate DOM-based XSS execution in the victim’s browser without the malicious payload ever touching the server.',
    saferSnippet:
      'element.textContent = userControlledText;\n// For timers, pass a function instead of a string:\nsetTimeout(() => runTask(userControlledText), 100);',
    explanation:
      'Safe text-only DOM APIs (textContent, innerText) do not parse HTML markup, and function callbacks avoid string evaluation.'
  },
  {
    id: 'unvalidated-url-schemes',
    title: 'Unvalidated URL Schemes in Links',
    pattern: new RegExp(
      '(?:(?:\\.href|\\.src|\\.action)\\s*=|window\\.location\\s*(?:\\.\\s*href\\s*)?=)\\s*(?!(?:["\']https?:\\/\\/|["\']\\/))',
      'g'
    ),
    impact:
      'Attackers inject javascript:alert(document.cookie) or data:text/html; URLs, executing arbitrary JavaScript when a user clicks the link.',
    saferSnippet:
      "const parsed = new URL(userUrl, window.location.origin);\nif (parsed.protocol === 'http:' || parsed.protocol === 'https:') {\n  link.href = parsed.toString();\n}",
    explanation:
      'Parsing URLs with new URL() and explicitly allowing only http: and https: blocks dangerous schemes like javascript: and data:.'
  },
  {
    id: 'unsafe-postmessage',
    title: 'Unsafe postMessage Handler',
    pattern: new RegExp(
      'window\\.addEventListener\\s*\\(\\s*["\']message["\']\\s*,\\s*(?:async\\s*)?\\(?\\s*(\\w+)',
      'g'
    ),
    impact:
      'Any malicious third-party website open in another tab or iframe can inject data into the DOM or trigger unauthorized actions if event.origin is unchecked.',
    saferSnippet:
      "window.addEventListener('message', (event) => {\n  if (event.origin !== 'https://trusted.example.com') return;\n  outputEl.textContent = String(event.data);\n});",
    explanation:
      'Validating event.origin against an exact allowlist of trusted origins before reading event.data ensures messages only come from authorized origins.'
  },
  {
    id: 'prototype-pollution',
    title: 'Prototype Pollution Risk',
    pattern: new RegExp(
      '(?:Object\\.assign\\s*\\(\\s*\\{\\s*\\}\\s*,|merge\\s*\\(|set\\s*\\()[\\s\\S]{0,80}(?:__proto__|constructor|prototype)',
      'gi'
    ),
    impact:
      'Attackers inject properties onto Object.prototype (such as template options or innerHTML fallbacks), escalating into DOM XSS.',
    saferSnippet:
      "const safeStore = new Map<string, unknown>();\nfor (const [k, v] of Object.entries(untrusted)) {\n  if (!['__proto__', 'constructor', 'prototype'].includes(k)) {\n    safeStore.set(k, v);\n  }\n}",
    explanation:
      'Filtering prototype keys, using Map instead of plain objects for dynamic keys, and freezing Object.prototype prevents prototype pollution.'
  },
  {
    id: 'framework-escape-hatches',
    title: 'Framework Escape Hatches & Dynamic Tags',
    pattern: new RegExp(
      '(?:dangerouslySetInnerHTML\\s*=\\s*\\{\\s*\\{\\s*__html:|v-html\\s*=|\\{\\s*\\.\\.\\.(?:props|untrusted|input)\\s*\\})',
      'g'
    ),
    impact:
      'Bypasses framework auto-escaping, allowing injection of <script> tags, <iframe> elements, or onerror event handlers.',
    saferSnippet:
      "import DOMPurify from 'dompurify';\nconst cleanHtml = { __html: DOMPurify.sanitize(rawHtml) };\nreturn <div dangerouslySetInnerHTML={cleanHtml} />;",
    explanation:
      'Sanitizing raw HTML with DOMPurify and avoiding spreading untrusted objects onto component props preserves framework XSS protections.'
  },
  {
    id: 'mxss-parser-differential',
    title: 'Parser Differentials / Mutation XSS (mXSS)',
    pattern: new RegExp(
      '(?:<svg|<math)[\\s\\S]{0,120}(?:innerHTML|outerHTML|dangerouslySetInnerHTML|v-html)',
      'gi'
    ),
    impact:
      'Browsers auto-repair invalid tag nesting (such as inside <svg> or <math>), mutating benign-looking markup into executable scripts after sanitization.',
    saferSnippet:
      'const safeSvg = DOMPurify.sanitize(rawMarkup, { USE_PROFILES: { svg: true, html: true } });\ncontainer.innerHTML = safeSvg;',
    explanation:
      'Sanitizing HTML in the browser immediately before DOM insertion with a DOM-aware sanitizer prevents browser parser differentials.'
  },
  {
    id: 'stored-xss-in-sql',
    title: 'Unescaped HTML/Script Payload Stored via SQL',
    pattern: new RegExp(
      '(?:INSERT\\s+INTO|UPDATE)\\b[\\s\\S]{0,180}(?:<script\\b|onerror\\s*=|onload\\s*=|javascript:)',
      'gi'
    ),
    impact:
      'Persists raw HTML/JavaScript payloads in the database, leading to Stored XSS whenever records are rendered in web views or admin dashboards.',
    saferSnippet:
      '-- Validate/strip markup before storing & parameterize queries:\nINSERT INTO comments (user_id, body) VALUES ($1, $2);',
    explanation:
      'Validating input server-side before database insertion, using parameterized queries, and encoding output on render prevents Stored XSS.'
  }
];

const alertedFindings = new Set<string>();
const cleanAlertedFiles = new Set<string>();
let latestHazard: HazardFinding | undefined;

export function createVulnsenseDiagnostics(): vscode.DiagnosticCollection {
  return vscode.languages.createDiagnosticCollection('vulnsense');
}

export function getLatestHazard(): HazardFinding | undefined {
  return latestHazard;
}

export async function checkCodeForXss(
  document: vscode.TextDocument,
  diagnosticCollection: vscode.DiagnosticCollection
): Promise<vscode.Diagnostic[]> {
  const fullText = document.getText();
  const diagnostics: vscode.Diagnostic[] = [];

  for (const rule of XSS_RULES) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = rule.pattern.exec(fullText)) !== null) {
      const matchedSnippet = match[0];
      const startPos = document.positionAt(match.index);
      const endPos = document.positionAt(match.index + matchedSnippet.length);
      const range = new vscode.Range(startPos, endPos);

      const diagnostic = new vscode.Diagnostic(
        range,
        `[Vulnsense XSS Alert: ${rule.title}] ${rule.impact}`,
        vscode.DiagnosticSeverity.Error
      );
      diagnostic.source = 'Vulnsense';
      diagnostic.code = rule.id;
      diagnostics.push(diagnostic);

      const findingKey = `${document.uri.toString()}:${startPos.line}:${rule.id}:${matchedSnippet}`;
      if (!alertedFindings.has(findingKey)) {
        alertedFindings.add(findingKey);
        const finding: HazardFinding = {
          rule,
          matchedSnippet,
          fileUri: document.uri,
          lineNumber: startPos.line + 1
        };
        latestHazard = finding;
        await showHazardPopup(finding);
      }

      if (match.index === rule.pattern.lastIndex) {
        rule.pattern.lastIndex++;
      }
    }
  }

  diagnosticCollection.set(document.uri, diagnostics);

  // Pop up a confirmation message when no XSS hazards are found
  if (diagnostics.length === 0) {
    const cleanKey = `${document.uri.toString()}:${fullText.trim()}`;
    if (!cleanAlertedFiles.has(cleanKey)) {
      cleanAlertedFiles.add(cleanKey);
      await vscode.window.showInformationMessage(
        'Vulnsense: Code looks clean — no XSS hazards detected.',
        { modal: false }
      );
    }
  }

  return diagnostics;
}

export async function showHazardPopup(finding: HazardFinding): Promise<void> {
  const detailBody = [
    `File: ${finding.fileUri.fsPath} (Line ${finding.lineNumber})`,
    '',
    '1. UNSAFE METHOD / CODE SNIPPET:',
    finding.matchedSnippet,
    '',
    '2. WHAT THIS COULD LEAD TO:',
    finding.rule.impact,
    '',
    '3. SAFER CODE SUGGESTION:',
    finding.rule.saferSnippet,
    '',
    '4. WHY IT WORKS BETTER:',
    finding.rule.explanation
  ].join('\n');

  const action = await vscode.window.showErrorMessage(
    `Vulnsense Hazard Alert: ${finding.rule.title}`,
    { modal: true, detail: detailBody },
    'Copy Safer Code'
  );

  if (action === 'Copy Safer Code') {
    await vscode.env.clipboard.writeText(finding.rule.saferSnippet);
    vscode.window.showInformationMessage('Vulnsense: Safer code snippet copied to clipboard.');
  }
}
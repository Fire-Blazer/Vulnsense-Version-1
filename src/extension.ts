import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import {
  checkCodeForXss,
  createVulnsenseDiagnostics,
  getLatestHazard,
  showHazardPopup
} from './checking';

export function activate(context: vscode.ExtensionContext) {
  const diagnosticCollection = createVulnsenseDiagnostics();
  context.subscriptions.push(diagnosticCollection);

  const analyzeInputCmd = vscode.commands.registerCommand('vulnsense.analyzeInput', async () => {
    const activeEditor = vscode.window.activeTextEditor;
    const defaultText = activeEditor ? activeEditor.document.getText() : '';

    const rawInput = await vscode.window.showInputBox({
      title: 'Vulnsense: Enter Code or Text Snippet to Scan',
      prompt: 'Paste or type code/text to parse into a .js or .sql file and scan for XSS',
      value: defaultText,
      ignoreFocusOut: true
    });

    if (!rawInput || !rawInput.trim()) {
      vscode.window.showWarningMessage('Vulnsense: No input text provided.');
      return;
    }

    const parsedFileUri = await parseTextToTargetFile(rawInput, context);
    const parsedDoc = await vscode.workspace.openTextDocument(parsedFileUri);
    await vscode.window.showTextDocument(parsedDoc, { preview: false });

    await checkCodeForXss(parsedDoc, diagnosticCollection);
  });

  const showDetailsCmd = vscode.commands.registerCommand('vulnsense.showHazardDetails', async () => {
    const latest = getLatestHazard();
    if (!latest) {
      vscode.window.showInformationMessage('Vulnsense: No XSS hazards detected yet.');
      return;
    }
    await showHazardPopup(latest);
  });

  const onChangeSub = vscode.workspace.onDidChangeTextDocument(async (event) => {
    const lang = event.document.languageId;
    if (['javascript', 'sql', 'plaintext', 'typescript'].includes(lang)) {
      await checkCodeForXss(event.document, diagnosticCollection);
    }
  });

  context.subscriptions.push(analyzeInputCmd, showDetailsCmd, onChangeSub);
}

async function parseTextToTargetFile(
  rawText: string,
  context: vscode.ExtensionContext
): Promise<vscode.Uri> {
  const cleanedCode = rawText.trim();
  const sqlPattern = /^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH)\b/i;
  const isSql = sqlPattern.test(cleanedCode);

  const extension = isSql ? '.sql' : '.js';
  const fileName = `vulnsense_parsed_${Date.now()}${extension}`;

  const workspaceFolders = vscode.workspace.workspaceFolders;
  let targetDir: string;

  if (workspaceFolders && workspaceFolders.length > 0) {
    targetDir = path.join(workspaceFolders[0].uri.fsPath, '.vulnsense');
  } else {
    targetDir = context.globalStorageUri.fsPath;
  }

  if (!fs.existsSync(targetDir)) {
    fs.mkdirSync(targetDir, { recursive: true });
  }

  const headerComment = isSql
    ? '-- Parsed by Vulnsense Extension\n'
    : '// Parsed by Vulnsense Extension\n';

  const fullFilePath = path.join(targetDir, fileName);
  fs.writeFileSync(fullFilePath, `${headerComment}${cleanedCode}\n`, 'utf8');

  return vscode.Uri.file(fullFilePath);
}

export function deactivate() {}
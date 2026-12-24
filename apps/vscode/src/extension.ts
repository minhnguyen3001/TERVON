import * as vscode from "vscode";
import { ClientError, TervonClient } from "./client";
import { buildZip, collectFiles, type WorkspaceFile } from "./collect";
import { localPath, SEVERITIES, strippedTop, toDiagnostics, type Finding } from "./diagnostics";

const DEFAULT_SERVER = "http://localhost:3000";
const BAD_SETTING = `TERVON: the server setting (tervon.serverUrl) must be a bare http or https address such as ${DEFAULT_SERVER}.`;
/** Fixed warning when the server did not type the upload as a repository: its verdict is then
 * not a code result, so it is not shown as one. */
export const NOT_A_REPOSITORY =
  "TERVON: the server did not treat the upload as a repository (no project file and no source file it reads), so no code rules ran.";
const SEND = "Send";
const SHOW_LIST = "Show file list";
// Same titles as the dashboard's verdict banner; never the word "safe".
const VERDICTS: Record<string, string> = {
  dangerous: "This looks dangerous",
  suspicious: "This looks suspicious",
  findings: "Serious findings",
  review: "Findings to review",
  no_rule_matched: "No rule matched",
  nothing_analysed: "Nothing was analysed",
};

/** The setting's origin, or null unless it is a bare http(s) origin (no path, query or login). */
export function serverOrigin(setting: unknown): string | null {
  if (typeof setting !== "string") return null;
  try {
    const url = new URL(setting.trim());
    const bare = url.pathname === "/" && !url.search && !url.hash && !url.username && !url.password;
    return ["http:", "https:"].includes(url.protocol) && bare ? url.origin : null;
  } catch {
    return null;
  }
}

function formatSize(bytes: number): string {
  if (bytes < 1000) return `${bytes} B`;
  return bytes < 1_000_000 ? `${(bytes / 1000).toFixed(1)} KB` : `${(bytes / 1_000_000).toFixed(1)} MB`;
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** Modal preview: count, size, server and every path; nothing is sent unless "Send" is chosen. */
async function confirm(files: WorkspaceFile[], skipped: number, origin: string): Promise<boolean> {
  const total = files.reduce((n, f) => n + f.size, 0);
  const message = `Send ${plural(files.length, "file")} (${formatSize(total)}) to ${origin} for a TERVON check? Do not send private code.`;
  const notSent = skipped ? `\n\n${plural(skipped, "file")} will not be sent (ignored, binary, too large or over the limits).` : "";
  const detail = `Files to send:\n${files.map((f) => `  ${f.path}`).join("\n")}${notSent}`;
  for (;;) {
    const choice = await vscode.window.showWarningMessage(message, { modal: true, detail }, SEND, SHOW_LIST);
    if (choice !== SHOW_LIST) return choice === SEND;
    // A long list can be cut in the dialog: an unsaved local editor shows all of it.
    const doc = await vscode.workspace.openTextDocument({ content: files.map((f) => `${f.path}\n`).join(""), language: "plaintext" });
    await vscode.window.showTextDocument(doc);
  }
}

async function checkWorkspace(output: vscode.OutputChannel, problems: vscode.DiagnosticCollection): Promise<void> {
  const origin = serverOrigin(vscode.workspace.getConfiguration("tervon").get<string>("serverUrl", DEFAULT_SERVER));
  if (!origin) {
    await vscode.window.showErrorMessage(BAD_SETTING);
    return;
  }
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder || folder.uri.scheme !== "file") {
    await vscode.window.showInformationMessage("TERVON: open a local folder first.");
    return;
  }
  let collected: ReturnType<typeof collectFiles>;
  try {
    collected = collectFiles(folder.uri.fsPath);
  } catch {
    await vscode.window.showErrorMessage("TERVON: could not read the workspace folder.");
    return;
  }
  const { files, skipped } = collected;
  if (!files.length) {
    await vscode.window.showInformationMessage("TERVON: no files to send (all are ignored, binary or too large).");
    return;
  }
  if (!(await confirm(files, skipped, origin))) return;

  // Counts and fixed words only: never file contents, paths, evidence or the session cookie.
  const total = files.reduce((n, f) => n + f.size, 0);
  output.appendLine(`Sending ${plural(files.length, "file")} (${formatSize(total)}); ${skipped} not sent.`);
  const client = new TervonClient(origin); // its session cookie lives only as long as this check
  let result: Record<string, unknown>;
  try {
    result = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: "TERVON: checking the workspace", cancellable: true },
      async (_progress, token) => {
        const abort = new AbortController();
        token.onCancellationRequested(() => abort.abort());
        await client.startSession(abort.signal);
        const id = await client.analyzeRepository(buildZip(files));
        return (await client.waitForResult(id, { signal: abort.signal })) as Record<string, unknown>;
      },
    );
  } catch (e) {
    const text = e instanceof ClientError ? e.message : "The check was stopped.";
    output.appendLine(`Check not finished: ${text}`);
    await vscode.window.showErrorMessage(`TERVON: ${text}`);
    return;
  }
  if (result.status !== "succeeded") {
    output.appendLine("Check not finished: the server could not complete the analysis.");
    await vscode.window.showErrorMessage("TERVON: the server could not complete the analysis. Please try again.");
    return;
  }

  const findings = (Array.isArray(result.findings) ? result.findings : []).filter(
    (f): f is Finding => typeof f === "object" && f !== null,
  );
  const sent = new Set(files.map((f) => f.path));
  problems.clear();
  problems.set([...toDiagnostics(findings, folder.uri, sent)]);
  const top = strippedTop(sent);
  const placed = (f: Finding) => localPath(f, sent, top) !== null;
  const inFiles = findings.filter(placed).length;
  const counts = new Map<string, number>();
  for (const f of findings) {
    if (placed(f)) continue;
    const sev = (SEVERITIES as readonly unknown[]).includes(f.severity) ? f.severity : "other";
    counts.set(sev, (counts.get(sev) ?? 0) + 1);
  }
  const order = [...SEVERITIES, "other"].filter((s) => counts.has(s));
  const verdict = VERDICTS[result.verdict as string] ?? "Result received";
  output.appendLine(
    `${verdict}: ${plural(inFiles, "finding")} in the Problems panel, ${findings.length - inFiles} without a file` +
      (order.length ? `: ${order.map((s) => `${s} ${counts.get(s)}`).join(", ")}.` : "."),
  );
  if (result.findings_truncated === true) output.appendLine("The server listed only its first findings.");
  const notRepository = result.input_type !== "repository";
  if (notRepository) output.appendLine(NOT_A_REPOSITORY);
  const notChecked = Array.isArray(result.did_not_check) ? result.did_not_check.filter((s) => typeof s === "string") : [];
  if (notChecked.length) {
    output.appendLine("What TERVON did not check:");
    for (const line of notChecked) output.appendLine(`  ${line.slice(0, 500)}`);
  }
  output.show(true);
  if (notRepository) await vscode.window.showWarningMessage(NOT_A_REPOSITORY);
  else await vscode.window.showInformationMessage(`TERVON: ${verdict}. ${plural(inFiles, "finding")} in the Problems panel.`);
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("TERVON");
  const problems = vscode.languages.createDiagnosticCollection("tervon");
  context.subscriptions.push(
    output,
    problems,
    vscode.commands.registerCommand("tervon.checkWorkspace", () => checkWorkspace(output, problems)),
  );
}

export function deactivate(): void {}

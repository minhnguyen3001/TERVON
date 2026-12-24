import * as vscode from "vscode";

/** The fields of the server's FindingOut that are used. `evidence` is never shown. */
export interface Finding {
  severity: string;
  rule_id: string | null;
  plain: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
}

const FALLBACK = "A TERVON rule matched here.";
export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
const LEVEL: Record<string, vscode.DiagnosticSeverity> = {
  CRITICAL: vscode.DiagnosticSeverity.Error,
  HIGH: vscode.DiagnosticSeverity.Error,
  MEDIUM: vscode.DiagnosticSeverity.Warning,
  LOW: vscode.DiagnosticSeverity.Information,
  INFO: vscode.DiagnosticSeverity.Information,
};

/** The one top folder the server strips from every path (engine _strip_top_folder, for GitHub
 * zips): every sent path starts with the same first segment and is longer than it plus "/". */
export function strippedTop(sent: Set<string>): string | null {
  const tops = new Set([...sent].map((p) => p.split("/", 1)[0]));
  if (tops.size !== 1) return null;
  const [top] = tops;
  return [...sent].every((p) => p.length > top.length + 1) ? top : null;
}

/** The sent file a finding is on, or null: the server's path is never trusted, only matched. */
export function localPath(f: Finding, sent: Set<string>, top = strippedTop(sent)): string | null {
  if (typeof f.file_path !== "string") return null;
  const path = top === null ? f.file_path : `${top}/${f.file_path}`;
  return sent.has(path) ? path : null;
}

function line(n: number | null, fallback: number): number {
  return Number.isInteger(n) && (n as number) >= 1 ? (n as number) - 1 : fallback;
}

/** One entry per file; message = the finding's plain words (fixed vocabulary), code = rule_id. */
export function toDiagnostics(findings: Finding[], root: vscode.Uri, sent: Set<string>): Map<vscode.Uri, vscode.Diagnostic[]> {
  const byPath = new Map<string, vscode.Diagnostic[]>();
  const top = strippedTop(sent);
  for (const f of findings) {
    const path = localPath(f, sent, top);
    if (path === null) continue;
    const start = line(f.line_start, 0);
    const end = Math.max(start, line(f.line_end, start));
    const d = new vscode.Diagnostic(
      new vscode.Range(start, 0, end, Number.MAX_SAFE_INTEGER),
      typeof f.plain === "string" && f.plain ? f.plain : FALLBACK,
      LEVEL[f.severity] ?? vscode.DiagnosticSeverity.Information,
    );
    d.source = "TERVON";
    if (typeof f.rule_id === "string") d.code = f.rule_id;
    const list = byPath.get(path) ?? [];
    list.push(d);
    byPath.set(path, list);
  }
  return new Map([...byPath].map(([p, d]) => [vscode.Uri.joinPath(root, ...p.split("/")), d]));
}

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

/** A finding is placed only on a file that was sent: the server's path is never trusted. */
export function placed(f: Finding, sent: Set<string>): boolean {
  return typeof f.file_path === "string" && sent.has(f.file_path);
}

function line(n: number | null, fallback: number): number {
  return Number.isInteger(n) && (n as number) >= 1 ? (n as number) - 1 : fallback;
}

/** One entry per file; message = the finding's plain words (fixed vocabulary), code = rule_id. */
export function toDiagnostics(findings: Finding[], root: vscode.Uri, sent: Set<string>): Map<vscode.Uri, vscode.Diagnostic[]> {
  const byPath = new Map<string, vscode.Diagnostic[]>();
  for (const f of findings) {
    if (!placed(f, sent)) continue;
    const start = line(f.line_start, 0);
    const end = Math.max(start, line(f.line_end, start));
    const d = new vscode.Diagnostic(
      new vscode.Range(start, 0, end, Number.MAX_SAFE_INTEGER),
      typeof f.plain === "string" && f.plain ? f.plain : FALLBACK,
      LEVEL[f.severity] ?? vscode.DiagnosticSeverity.Information,
    );
    d.source = "TERVON";
    if (typeof f.rule_id === "string") d.code = f.rule_id;
    const list = byPath.get(f.file_path!) ?? [];
    list.push(d);
    byPath.set(f.file_path!, list);
  }
  return new Map([...byPath].map(([p, d]) => [vscode.Uri.joinPath(root, ...p.split("/")), d]));
}

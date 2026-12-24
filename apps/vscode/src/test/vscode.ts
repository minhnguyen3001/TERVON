// A small stand-in for the `vscode` module (aliased in vitest.config.mts): only what the
// extension uses, with every UI call recorded so tests can check what the user saw.
import { vi } from "vitest";

export class Uri {
  private constructor(
    readonly scheme: string,
    readonly fsPath: string,
  ) {}
  static file(path: string): Uri {
    return new Uri("file", path);
  }
  static joinPath(base: Uri, ...parts: string[]): Uri {
    return new Uri(base.scheme, [base.fsPath, ...parts].join("/"));
  }
  toString(): string {
    return `${this.scheme}://${this.fsPath}`;
  }
}

export class Range {
  constructor(
    readonly startLine: number,
    readonly startCharacter: number,
    readonly endLine: number,
    readonly endCharacter: number,
  ) {}
}

export enum DiagnosticSeverity {
  Error = 0,
  Warning = 1,
  Information = 2,
  Hint = 3,
}

export class Diagnostic {
  source?: string;
  code?: string;
  constructor(
    readonly range: Range,
    readonly message: string,
    readonly severity: DiagnosticSeverity,
  ) {}
}

export enum ProgressLocation {
  Notification = 15,
}

export const output: string[] = [];
export const diagnostics = new Map<Uri, Diagnostic[]>();
export const commandsRegistered = new Map<string, () => unknown>();
const settings: Record<string, unknown> = {};

export function setSetting(key: string, value: unknown): void {
  settings[key] = value;
}

export function reset(): void {
  output.length = 0;
  diagnostics.clear();
  commandsRegistered.clear();
  for (const k of Object.keys(settings)) delete settings[k];
  workspace.workspaceFolders = undefined;
  vi.clearAllMocks();
}

export const commands = {
  registerCommand: vi.fn((id: string, fn: () => unknown) => {
    commandsRegistered.set(id, fn);
    return { dispose() {} };
  }),
};

export const window = {
  showWarningMessage: vi.fn<(...args: unknown[]) => Promise<string | undefined>>(async () => undefined),
  showInformationMessage: vi.fn<(...args: unknown[]) => Promise<undefined>>(async () => undefined),
  showErrorMessage: vi.fn<(...args: unknown[]) => Promise<undefined>>(async () => undefined),
  showTextDocument: vi.fn(async () => undefined),
  createOutputChannel: vi.fn(() => ({
    appendLine: (line: string) => output.push(line),
    show() {},
    dispose() {},
  })),
  withProgress: vi.fn(
    async <T>(_opts: unknown, task: (p: unknown, token: { isCancellationRequested: boolean; onCancellationRequested: (f: () => void) => unknown }) => Promise<T>) =>
      task({ report() {} }, { isCancellationRequested: false, onCancellationRequested: () => ({ dispose() {} }) }),
  ),
};

export const workspace = {
  workspaceFolders: undefined as { uri: Uri; name: string }[] | undefined,
  getConfiguration: vi.fn((section: string) => ({
    get: <T>(key: string, fallback?: T) => (`${section}.${key}` in settings ? settings[`${section}.${key}`] : fallback) as T,
  })),
  openTextDocument: vi.fn(async (opts: { content: string }) => opts),
};

export const languages = {
  createDiagnosticCollection: vi.fn(() => ({
    set: (entries: [Uri, Diagnostic[]][]) => entries.forEach(([u, d]) => diagnostics.set(u, d)),
    clear: () => diagnostics.clear(),
    dispose() {},
  })),
};

import ts from 'typescript';
import path from 'node:path';

export interface ParseResult {
  sourceFile: ts.SourceFile;
  hasErrors: boolean;
  diagnostics: string[];
}

/**
 * Maps a file extension to the corresponding ts.ScriptKind.
 */
export function getScriptKindForPath(filePath: string): ts.ScriptKind {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case '.ts':
      return ts.ScriptKind.TS;
    case '.tsx':
      return ts.ScriptKind.TSX;
    case '.jsx':
      return ts.ScriptKind.JSX;
    case '.js':
    case '.mjs':
    case '.cjs':
      return ts.ScriptKind.JS;
    default:
      return ts.ScriptKind.TSX; // TSX covers most modern JS/TS/JSX constructs safely
  }
}

/**
 * Safely parses source code into a TypeScript SourceFile AST.
 *
 * Requirements:
 * - Never executes or evaluates code.
 * - Captures syntax diagnostics without throwing.
 * - Returns the partial AST even if recoverable syntax errors exist.
 */
export function parseSourceCode(filePath: string, content: string): ParseResult {
  const scriptKind = getScriptKindForPath(filePath);

  // Strip UTF-8 BOM if present
  let sourceText = content;
  if (sourceText.charCodeAt(0) === 0xfeff) {
    sourceText = sourceText.slice(1);
  }

  const sourceFile = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    scriptKind
  );

  const parseDiagnostics: ts.Diagnostic[] =
    (sourceFile as unknown as { parseDiagnostics?: ts.Diagnostic[] }).parseDiagnostics ?? [];
  const hasErrors = parseDiagnostics.length > 0;

  const diagnostics = parseDiagnostics.map((d: ts.Diagnostic) => {
    const rawMsg = typeof d.messageText === 'string' ? d.messageText : d.messageText.messageText;
    if (d.file && typeof d.start === 'number') {
      const { line, character } = d.file.getLineAndCharacterOfPosition(d.start);
      return `Line ${line + 1}:${character + 1} - ${rawMsg}`;
    }
    return rawMsg;
  });

  return {
    sourceFile,
    hasErrors,
    diagnostics
  };
}

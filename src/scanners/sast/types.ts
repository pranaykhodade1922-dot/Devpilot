import type ts from 'typescript';
import type { SecurityFinding, SeverityLevel, ConfidenceLevel } from '../../core/finding.js';
import type { SkippedFileRecord } from '../secret/types.js';

export type SastScanStatus = 'CLEAN' | 'VULNERABLE' | 'PARTIAL' | 'FAILED';

export type SastProgressStage = 'discovery' | 'analyzing' | 'completed';

export interface SastProgressEvent {
  stage: SastProgressStage;
  status: 'started' | 'progress' | 'completed' | 'failed' | 'skipped' | 'partial';
  outcome?: 'clean' | 'vulnerable';
  completed?: number;
  total?: number;
  message?: string;
  metadata?: {
    currentFile?: string; // Relative path only, never absolute
    eligibleFilesCount?: number;
    sastFilesCount?: number;
    processedFilesCount?: number;
    linesExamined?: number;
    hasSyntaxErrors?: boolean;
    findingsCount?: number;
    errorSkippedCount?: number;
    intentionalSkippedCount?: number;
    durationMs?: number;
    errorMessage?: string;
  };
}

export interface SastFindingCandidate {
  node: ts.Node;
  severity?: SeverityLevel;
  confidence?: ConfidenceLevel;
  evidence?: string;
  notes?: string;
}

export interface SastRuleContext {
  node: ts.Node;
  sourceFile: ts.SourceFile;
  filePath: string;
  relPath: string;
  isShadowed: (identifier: string) => boolean;
  resolveImport: (identifierName: string) => { canonicalSource: string; exportedName: string } | undefined;
  isNamespaceImport: (identifierName: string) => string | undefined;
}

export interface SastRule {
  id: string;
  name: string;
  category: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  cwe: string[];
  owasp: string[];
  description: string;
  remediation: string;
  check: (ctx: SastRuleContext) => SastFindingCandidate[] | null;
}

export interface SastScanSummary {
  totalFilesScanned: number;
  totalLinesScanned: number;
  findingsCount: number;
  severityCounts: Record<SeverityLevel, number>;
  scanStatus: SastScanStatus;
  skippedFiles: SkippedFileRecord[];
  errorSkippedCount: number;
  intentionalSkippedCount: number;
  durationMs: number;
  hasSyntaxErrors?: boolean;
  /** Count of eligible files successfully read and scanned */
  scannedFilesCount?: number;
  /** Count of files with syntax or parse errors */
  syntaxErrorCount?: number;
  /** Count of files unreadable due to I/O or permission errors */
  unreadableCount?: number;
  /** Count of files skipped due to exceeding max file size limit */
  oversizedCount?: number;
  /** Relative paths of source files successfully read and analyzed */
  scannedFilePaths?: string[];
}

export interface SastScanResult {
  summary: SastScanSummary;
  findings: SecurityFinding[];
}

export interface SastScanOptions {
  cwd?: string;
  maxFileSize?: number;
  respectGitignore?: boolean;
  customRules?: SastRule[];
  onProgress?: (event: SastProgressEvent) => void;
}

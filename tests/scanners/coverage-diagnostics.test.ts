import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { scanSecrets, scanFileForSecrets } from '../../src/scanners/secret/secret-scanner.js';
import { scanSast } from '../../src/scanners/sast/sast-scanner.js';
import { parseSourceCode } from '../../src/scanners/sast/parser.js';
import { runScan } from '../../src/cli/commands/scan.js';
import { CLI_EXIT_CODES } from '../../src/cli/commands/security.js';
import { sanitizeErrorMessage, toRelativePosixPath } from '../../src/utils/sanitizer.js';

describe('Coverage Diagnostics and Incomplete Scan Resilience', () => {
  let tempDir: string;
  let logSpy: ReturnType<typeof vi.spyOn>;
  let originalExitCode: number | undefined;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devpilot-coverage-test-'));
    logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    originalExitCode = process.exitCode;
    process.exitCode = 0;
  });

  afterEach(() => {
    logSpy.mockRestore();
    vi.restoreAllMocks();
    process.exitCode = originalExitCode;
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Ignore windows temp cleanup errors
    }
  });

  describe('Blocker 1 & 2: Cross-Scanner Isolation & Coverage Accuracy', () => {
    it('1. Oversized data.csv does not affect SAST status', async () => {
      // Oversized CSV data file (>2MB)
      const csvPath = path.join(tempDir, 'data.csv');
      fs.writeFileSync(csvPath, Buffer.alloc(2.2 * 1024 * 1024, 'col1,col2\n1,2\n'));

      // Valid JS source file
      const jsPath = path.join(tempDir, 'index.js');
      fs.writeFileSync(jsPath, 'console.log("hello world");\n');

      // Secret scanner should see data.csv as oversized -> PARTIAL
      const secResult = await scanSecrets({ cwd: tempDir, maxFileSize: 2 * 1024 * 1024 });
      expect(secResult.summary.scanStatus).toBe('PARTIAL');
      expect(secResult.summary.errorSkippedCount).toBe(1);

      // SAST scanner MUST ignore data.csv and remain CLEAN
      const sastResult = await scanSast({ cwd: tempDir, maxFileSize: 2 * 1024 * 1024 });
      expect(sastResult.summary.scanStatus).toBe('CLEAN');
      expect(sastResult.summary.errorSkippedCount).toBe(0);
      expect(sastResult.summary.hasSyntaxErrors).toBe(false);
      expect(sastResult.findings.length).toBe(0);
      expect(sastResult.summary.skippedFiles.some((s) => s.filePath.endsWith('data.csv'))).toBe(false);
    });

    it('2. Permission-denied data.csv does not affect SAST status', async () => {
      // Create data.csv and index.js
      const csvPath = path.join(tempDir, 'data.csv');
      fs.writeFileSync(csvPath, 'secret,data\n1,2\n');
      const jsPath = path.join(tempDir, 'index.js');
      fs.writeFileSync(jsPath, 'console.log("hello world");\n');

      // Mock fs.promises.stat to simulate EACCES on data.csv during crawling
      const originalStat = fs.promises.stat;
      vi.spyOn(fs.promises, 'stat').mockImplementation(async (targetPath, opts) => {
        const str = String(targetPath);
        if (str.endsWith('data.csv')) {
          const err: any = new Error("EACCES: permission denied, stat 'data.csv'");
          err.code = 'EACCES';
          throw err;
        }
        return originalStat(targetPath, opts);
      });

      // Secret scanner sees data.csv error -> PARTIAL
      const secResult = await scanSecrets({ cwd: tempDir });
      expect(secResult.summary.scanStatus).toBe('PARTIAL');
      expect(secResult.summary.errorSkippedCount).toBe(1);

      // SAST scanner MUST ignore data.csv permission error and remain CLEAN
      const sastResult = await scanSast({ cwd: tempDir });
      expect(sastResult.summary.scanStatus).toBe('CLEAN');
      expect(sastResult.summary.errorSkippedCount).toBe(0);
      expect(sastResult.summary.skippedFiles.some((s) => s.filePath.endsWith('data.csv'))).toBe(false);
    });

    it('3. Permission-denied app.ts correctly makes SAST PARTIAL', async () => {
      const appPath = path.join(tempDir, 'app.ts');
      fs.writeFileSync(appPath, 'export const x = 1;\n');

      // Mock fs.promises.stat to simulate EACCES on app.ts during crawling
      const originalStat = fs.promises.stat;
      vi.spyOn(fs.promises, 'stat').mockImplementation(async (targetPath, opts) => {
        const str = String(targetPath);
        if (str.endsWith('app.ts')) {
          const err: any = new Error("EACCES: permission denied, stat 'app.ts'");
          err.code = 'EACCES';
          throw err;
        }
        return originalStat(targetPath, opts);
      });

      const sastResult = await scanSast({ cwd: tempDir });
      expect(sastResult.summary.scanStatus).toBe('PARTIAL');
      expect(sastResult.summary.errorSkippedCount).toBe(1);
      expect(sastResult.summary.unreadableCount).toBe(1);

      const skipped = sastResult.summary.skippedFiles.find((s) => s.filePath === 'app.ts');
      expect(skipped).toBeDefined();
      expect(skipped?.reason).toBe('PERMISSION_DENIED');
      expect(skipped?.filePath).toBe('app.ts');
    });

    it('4. Oversized app.ts correctly makes SAST PARTIAL', async () => {
      const appPath = path.join(tempDir, 'app.ts');
      fs.writeFileSync(appPath, Buffer.alloc(2.2 * 1024 * 1024, 'export const big = 1;\n'));

      const sastResult = await scanSast({ cwd: tempDir, maxFileSize: 2 * 1024 * 1024 });
      expect(sastResult.summary.scanStatus).toBe('PARTIAL');
      expect(sastResult.summary.errorSkippedCount).toBe(1);
      expect(sastResult.summary.oversizedCount).toBe(1);
      expect(sastResult.summary.hasSyntaxErrors).toBe(false);

      const skipped = sastResult.summary.skippedFiles.find((s) => s.reason === 'TOO_LARGE');
      expect(skipped).toBeDefined();
      expect(skipped?.filePath).toBe('app.ts');
      expect(skipped?.details).toContain('exceeds limit');
    });

    it('5. Malformed app.ts produces actual parser diagnostics', async () => {
      const appPath = path.join(tempDir, 'app.ts');
      fs.writeFileSync(appPath, 'const bad = { unclosed: 123');

      const sastResult = await scanSast({ cwd: tempDir });
      expect(sastResult.summary.scanStatus).toBe('PARTIAL');
      expect(sastResult.summary.hasSyntaxErrors).toBe(true);
      expect(sastResult.summary.syntaxErrorCount).toBe(1);

      const skipped = sastResult.summary.skippedFiles.find((s) => s.reason === 'PARTIAL_ANALYSIS');
      expect(skipped).toBeDefined();
      expect(skipped?.filePath).toBe('app.ts');
      expect(skipped?.details).toMatch(/Line \d+:\d+/);
    });

    it('audits coverage metrics and verifies zero double-counting', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'audit-test', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'package-lock.json'),
        JSON.stringify({ name: 'audit-test', version: '1.0.0', lockfileVersion: 3, packages: {} }, null, 2)
      );

      // 1 oversized file (app.ts > 2MB - skipped by both scanners)
      fs.writeFileSync(
        path.join(tempDir, 'app.ts'),
        Buffer.alloc(2.2 * 1024 * 1024, 'export const a = 1;\n')
      );

      // 1 malformed file (broken.ts - syntax error in SAST)
      fs.writeFileSync(
        path.join(tempDir, 'broken.ts'),
        'function f( { const x = ;'
      );

      // 1 clean file (clean.ts)
      fs.writeFileSync(
        path.join(tempDir, 'clean.ts'),
        'export const safe = true;\n'
      );

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();
      // app.ts has 2 diagnostic records (Secret + SAST TOO_LARGE), broken.ts has 1 (SAST PARTIAL_ANALYSIS)
      expect(cov.incompleteDiagnosticsCount).toBe(3);
      expect(cov.incompleteUniqueFilesCount).toBe(2);
      expect(cov.incompleteFiles.length).toBe(3);
      expect(cov.oversizedCount).toBe(2);
      expect(cov.partialAnalysisCount).toBe(1);
      expect(cov.unreadableCount).toBe(0);

      // Verify mathematical balance:
      // totalDiscovered = totalSuccessfullyScanned + totalFilesWithPartialScannerCoverage + totalUnscannedFiles + intentionallyExcludedCount
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
      expect(cov.totalScanned).toBe(cov.totalSuccessfullyScanned + cov.totalFilesWithPartialScannerCoverage);
      expect(cov.incompleteUniqueFilesCount).toBe(cov.totalFilesWithPartialScannerCoverage + cov.totalUnscannedFiles);
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(1); // broken.ts (scanned for secrets, SAST parse error)
      expect(cov.totalUnscannedFiles).toBe(1); // app.ts (oversized, unscanned by any scanner)
      expect(cov.totalSuccessfullyScanned).toBe(3); // package.json, package-lock.json, clean.ts
      expect(cov.totalScanned).toBe(4); // 3 successfully scanned + 1 partial coverage
      expect(cov.totalDiscovered).toBe(5); // 3 clean + 1 partial + 1 unscanned + 0 excluded

      // Verify app.ts has records from both secret and sast scanners (diagnostics separated from unique count)
      const appRecords = cov.incompleteFiles.filter((f) => f.filePath === 'app.ts');
      expect(appRecords.length).toBe(2);
      expect(appRecords.map((r) => r.scanner).sort()).toEqual(['sast', 'secret']);
    });

    it('Scenario 1: Secret scanner READ_ERROR + SAST OK -> partially covered', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'read-err-sast-ok', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'app.ts'),
        'export const value = 42;\n'
      );

      // Simulate read error during secret scanning on app.ts, but successful read in SAST
      let secretReadDone = false;
      const originalReadFile = fs.promises.readFile;
      vi.spyOn(fs.promises, 'readFile').mockImplementation(async (filePath, options) => {
        const str = String(filePath);
        if (str.endsWith('app.ts') && !secretReadDone) {
          secretReadDone = true;
          const err: any = new Error("EIO: i/o error, read 'app.ts'");
          err.code = 'EIO';
          throw err;
        }
        return originalReadFile(filePath, options);
      });

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(1);
      expect(cov.totalUnscannedFiles).toBe(0);
      expect(cov.incompleteUniqueFilesCount).toBe(1);
      expect(cov.incompleteDiagnosticsCount).toBe(1);
      expect(cov.incompleteFiles[0]?.scanner).toBe('secret');
      expect(cov.incompleteFiles[0]?.reason).toBe('READ_ERROR');

      // Invariant holds
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
      expect(cov.totalScanned).toBe(cov.totalSuccessfullyScanned + cov.totalFilesWithPartialScannerCoverage);
    });

    it('Scenario 2: Secret scanner OK + SAST parser error -> partially covered', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'sec-ok-sast-err', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'broken.ts'),
        'const syntaxError = { bad: ;'
      );

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(1);
      expect(cov.totalUnscannedFiles).toBe(0);
      expect(cov.incompleteUniqueFilesCount).toBe(1);
      expect(cov.incompleteDiagnosticsCount).toBe(1);
      expect(cov.incompleteFiles[0]?.scanner).toBe('sast');
      expect(cov.incompleteFiles[0]?.reason).toBe('PARTIAL_ANALYSIS');

      // Invariant holds
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
      expect(cov.totalScanned).toBe(cov.totalSuccessfullyScanned + cov.totalFilesWithPartialScannerCoverage);
    });

    it('Scenario 3: Secret scanner TOO_LARGE + SAST not applicable -> unscanned', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'oversized-non-code', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'data.json'),
        Buffer.alloc(2.2 * 1024 * 1024, '{"key": "val"}\n')
      );

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(0);
      expect(cov.totalUnscannedFiles).toBe(1);
      expect(cov.incompleteUniqueFilesCount).toBe(1);
      expect(cov.incompleteDiagnosticsCount).toBe(1);
      expect(cov.incompleteFiles[0]?.scanner).toBe('secret');
      expect(cov.incompleteFiles[0]?.reason).toBe('TOO_LARGE');

      // Invariant holds
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
      expect(cov.totalScanned).toBe(cov.totalSuccessfullyScanned + cov.totalFilesWithPartialScannerCoverage);
    });

    it('Scenario 4 & 5: Both applicable scanners fail + multiple diagnostics for one file', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'both-fail', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'locked.ts'),
        Buffer.alloc(2.2 * 1024 * 1024, 'export const huge = 1;\n')
      );

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();
      // locked.ts produces 2 diagnostic records (Secret scanner TOO_LARGE + SAST scanner TOO_LARGE)
      expect(cov.incompleteDiagnosticsCount).toBe(2);
      // But only 1 unique file
      expect(cov.incompleteUniqueFilesCount).toBe(1);
      expect(cov.totalUnscannedFiles).toBe(1);
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(0);

      // Invariant strictly uses unique files (1), not diagnostic records (2)
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
      expect(cov.totalDiscovered).toBe(cov.totalSuccessfullyScanned + 1 + 0);
    });

    it('Scenario 6: File scanned by only one applicable scanner (e.g. non-JS/TS text files)', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'single-scanner-test', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(path.join(tempDir, 'README.md'), '# Documentation\nSample markdown file.\n');
      fs.writeFileSync(path.join(tempDir, 'config.yaml'), 'app:\n  port: 8080\n  env: production\n');
      fs.writeFileSync(path.join(tempDir, 'data.csv'), 'name,count\nitem1,10\nitem2,20\n');

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();
      expect(cov.incompleteFiles.length).toBe(0);
      expect(cov.incompleteDiagnosticsCount).toBe(0);
      expect(cov.incompleteUniqueFilesCount).toBe(0);
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(0);
      expect(cov.totalUnscannedFiles).toBe(0);
      expect(cov.totalSuccessfullyScanned).toBe(4); // package.json, README.md, config.yaml, data.csv
      expect(cov.totalScanned).toBe(4);
      expect(cov.totalDiscovered).toBe(4);

      // Invariant holds
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
    });

    it('handles complex mix: malformed TS, duplicate records, unreadable files, oversized files, and gitignored files', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'complex-audit-test', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(path.join(tempDir, '.gitignore'), 'ignored.txt\n*.log\n');
      fs.writeFileSync(path.join(tempDir, 'ignored.txt'), 'this is gitignored\n');
      fs.writeFileSync(path.join(tempDir, 'debug.log'), 'log output\n');
      fs.writeFileSync(path.join(tempDir, 'clean.ts'), 'export const active = true;\n');
      fs.writeFileSync(path.join(tempDir, 'broken.ts'), 'export const syntaxErr = { unclosed: ');
      fs.writeFileSync(path.join(tempDir, 'huge.csv'), Buffer.alloc(2.2 * 1024 * 1024, 'col1,col2\n'));
      fs.writeFileSync(path.join(tempDir, 'huge.ts'), Buffer.alloc(2.2 * 1024 * 1024, 'export const huge = 1;\n'));

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      expect(cov).toBeDefined();

      // Check partition invariant
      expect(cov.totalDiscovered).toBe(
        cov.totalSuccessfullyScanned +
        cov.totalFilesWithPartialScannerCoverage +
        cov.totalUnscannedFiles +
        cov.intentionallyExcludedCount
      );
      expect(cov.totalScanned).toBe(cov.totalSuccessfullyScanned + cov.totalFilesWithPartialScannerCoverage);
      expect(cov.incompleteDiagnosticsCount).toBe(4); // broken.ts (1), huge.csv (1), huge.ts (2: secret + sast)
      expect(cov.incompleteUniqueFilesCount).toBe(3); // broken.ts, huge.csv, huge.ts

      // broken.ts: scanned for secrets, but has SAST parse diagnostic
      expect(cov.totalFilesWithPartialScannerCoverage).toBe(1);
      // huge.csv (oversized) and huge.ts (oversized): neither scanned by any scanner
      expect(cov.totalUnscannedFiles).toBe(2);
      // package.json, .gitignore, clean.ts scanned cleanly
      expect(cov.totalSuccessfullyScanned).toBe(3);
      // ignored.txt and debug.log are intentionally excluded
      expect(cov.intentionallyExcludedCount).toBe(2);

      // Total discovered = 3 + 1 + 2 + 2 = 8 files
      expect(cov.totalDiscovered).toBe(8);

      // Verify broken.ts is in incompleteFiles with parser diagnostic
      const brokenRecord = cov.incompleteFiles.find((f) => f.filePath === 'broken.ts');
      expect(brokenRecord).toBeDefined();
      expect(brokenRecord?.scanner).toBe('sast');
      expect(brokenRecord?.reason).toBe('PARTIAL_ANALYSIS');

      // Verify huge.ts has 2 diagnostic records (Secret + SAST), but counted as 1 unique unscanned file
      const hugeTsRecords = cov.incompleteFiles.filter((f) => f.filePath === 'huge.ts');
      expect(hugeTsRecords.length).toBe(2);
      expect(hugeTsRecords.map((r) => r.scanner).sort()).toEqual(['sast', 'secret']);
    });
  });

  describe('Privacy & Path Sanitization', () => {
    it('guarantees no absolute paths exist in incomplete files or diagnostics while projectRoot remains intentionally absolute', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'privacy-test', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'package-lock.json'),
        JSON.stringify({ name: 'privacy-test', version: '1.0.0', lockfileVersion: 3, packages: {} }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'large.txt'),
        Buffer.alloc(2.5 * 1024 * 1024, 'content\n')
      );

      const scanResult = await runScan(tempDir);
      const cov = scanResult.summary.coverage!;

      // projectRoot is intentionally absolute top-level metadata anchoring the scan location for CI runners
      expect(path.isAbsolute(scanResult.summary.projectRoot)).toBe(true);

      // All diagnostic fields, relative file paths, and detail messages must be sanitized
      for (const inc of cov.incompleteFiles) {
        expect(path.isAbsolute(inc.filePath)).toBe(false);
        expect(inc.filePath.includes('\\')).toBe(false);
        expect(inc.filePath).not.toContain(tempDir);
        expect(inc.details).not.toContain(tempDir);
        expect(inc.details).not.toMatch(/[A-Za-z]:\\[^'"]+/);
      }
    });

    it('sanitizes Windows absolute paths and host usernames from error messages', () => {
      // Windows path with username
      const winErr = new Error("EACCES: permission denied, open 'C:\\Users\\SecretAdmin\\Documents\\app\\secrets.env'");
      (winErr as any).code = 'EACCES';
      const sanitizedWin = sanitizeErrorMessage(winErr, 'C:\\Users\\SecretAdmin\\Documents\\app');
      expect(sanitizedWin).toBe('Permission denied reading path');
      expect(sanitizedWin).not.toContain('SecretAdmin');
      expect(sanitizedWin).not.toContain('C:\\Users');
      expect(sanitizedWin).not.toContain('secrets.env');

      // POSIX path with username
      const posixErr = new Error("EACCES: permission denied, open '/home/deployer/keys/private.key'");
      (posixErr as any).code = 'EACCES';
      const sanitizedPosix = sanitizeErrorMessage(posixErr, '/home/deployer/keys');
      expect(sanitizedPosix).toBe('Permission denied reading path');
      expect(sanitizedPosix).not.toContain('deployer');
      expect(sanitizedPosix).not.toContain('/home/');
      expect(sanitizedPosix).not.toContain('private.key');

      // Generic I/O error
      const ioErr = new Error("ENOENT: no such file or directory, open 'C:\\Users\\victim\\AppData\\config.json'");
      (ioErr as any).code = 'ENOENT';
      const sanitizedIO = sanitizeErrorMessage(ioErr, 'C:\\Users\\victim');
      expect(sanitizedIO).not.toContain('victim');
      expect(sanitizedIO).not.toContain('AppData');
    });

    it('normalizes arbitrary paths to relative POSIX format', () => {
      const absPath = path.join(tempDir, 'src', 'components', 'button.tsx');
      const relPosix = toRelativePosixPath(absPath, tempDir);
      expect(relPosix).toBe('src/components/button.tsx');
      expect(path.isAbsolute(relPosix)).toBe(false);
      expect(relPosix.includes('\\')).toBe(false);
    });
  });

  describe('Blocker 4: Unified Scan, JSON Output & Exit Codes', () => {
    it('preserves security findings alongside partial coverage and returns exit code 3', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'partial-vuln-test', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'package-lock.json'),
        JSON.stringify({ name: 'partial-vuln-test', version: '1.0.0', lockfileVersion: 3, packages: {} }, null, 2)
      );
      // Construct synthetic token dynamically to prevent static GitHub Push Protection pattern triggers
      const dummySlackToken = ['xoxb', '123456789012', '1234567890123', 'abcdefghijklmnopqrstuvwx'].join('-');
      fs.writeFileSync(
        path.join(tempDir, 'api.ts'),
        `const slackToken = "${dummySlackToken}";\n`
      );
      fs.writeFileSync(
        path.join(tempDir, 'large.data'),
        Buffer.alloc(2.5 * 1024 * 1024, 'data\n')
      );

      const scanResult = await runScan(tempDir);

      expect(scanResult.findings.length).toBeGreaterThanOrEqual(1);
      const slackFinding = scanResult.findings.find((f) => f.vulnerabilityId === 'SEC-SLACK-001');
      expect(slackFinding).toBeDefined();

      expect(scanResult.summary.scanStatus).toBe('PARTIAL');
      expect(process.exitCode).toBe(3);
    });

    it('outputs structured JSON coverage report without path leakage when --json is passed', async () => {
      fs.writeFileSync(
        path.join(tempDir, 'package.json'),
        JSON.stringify({ name: 'json-test', version: '1.0.0' }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'package-lock.json'),
        JSON.stringify({ name: 'json-test', version: '1.0.0', lockfileVersion: 3, packages: {} }, null, 2)
      );
      fs.writeFileSync(
        path.join(tempDir, 'oversized.txt'),
        Buffer.alloc(2.2 * 1024 * 1024, 'text\n')
      );

      const scanResult = await runScan(tempDir, { json: true });

      expect(scanResult.summary.coverage).toBeDefined();
      expect(scanResult.summary.coverage?.incompleteFiles.length).toBe(1);
      expect(scanResult.summary.coverage?.incompleteFiles[0]?.reason).toBe('TOO_LARGE');
      expect(scanResult.summary.coverage?.incompleteFiles[0]?.filePath).toBe('oversized.txt');

      expect(logSpy).toHaveBeenCalled();
      const rawJson = logSpy.mock.calls[0]?.[0] as string;
      const parsed = JSON.parse(rawJson);
      expect(parsed.summary.coverage).toBeDefined();
      expect(parsed.summary.coverage.incompleteFiles[0].reason).toBe('TOO_LARGE');
      expect(parsed.summary.coverage.incompleteFiles[0].filePath).toBe('oversized.txt');
    });
  });
});

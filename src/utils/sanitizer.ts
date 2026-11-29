import path from 'node:path';

/**
 * Normalizes any file path into a relative POSIX-style path relative to rootDir.
 * Converts absolute filesystem paths to relative POSIX paths in diagnostics and reports.
 */
export function toRelativePosixPath(filePath: string, rootDir: string): string {
  if (!filePath || filePath === '.' || filePath === rootDir) {
    return '.';
  }
  const norm = filePath.replace(/\\/g, '/');
  if (path.isAbsolute(filePath)) {
    const rel = path.relative(rootDir, filePath).replace(/\\/g, '/');
    return rel || '.';
  }
  return norm;
}

/**
 * Sanitizes filesystem error messages by replacing absolute filesystem paths
 * with normalized relative paths or safe, controlled descriptions.
 * Strips host user directories, home directories, and system roots from diagnostic errors.
 */
export function sanitizeErrorMessage(err: unknown, rootDir?: string): string {
  if (!err) {
    return 'Unknown I/O error occurred';
  }

  const code = (err as { code?: string }).code;
  if (code === 'EACCES' || code === 'EPERM') {
    return 'Permission denied reading path';
  }
  if (code === 'ENOENT') {
    return 'Path does not exist';
  }
  if (code === 'EISDIR') {
    return 'Expected file but found directory';
  }
  if (code === 'ENOTDIR') {
    return 'Expected directory but found file';
  }
  if (code === 'EMFILE' || code === 'ENFILE') {
    return 'Too many open files (descriptor limit reached)';
  }
  if (code === 'EBUSY') {
    return 'Resource busy or locked by another process';
  }

  let msg = err instanceof Error ? err.message : String(err);

  // If rootDir is provided, strip it from the message
  if (rootDir) {
    const normRoot = rootDir.replace(/\\/g, '/');
    const escapedRoot = rootDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const escapedNormRoot = normRoot.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    msg = msg.replace(new RegExp(escapedRoot, 'g'), '.');
    msg = msg.replace(new RegExp(escapedNormRoot, 'g'), '.');
  }

  // Strip Windows drive paths (e.g. C:\Users\... or C:/Users/...)
  msg = msg.replace(/[A-Za-z]:[\\/][^\s'",;()]+/g, (match) => {
    return rootDir ? (path.relative(rootDir, match).replace(/\\/g, '/') || '.') : path.basename(match);
  });

  // Strip POSIX absolute paths (e.g. /Users/..., /home/..., /var/..., /tmp/...)
  msg = msg.replace(/(?:\/(?:Users|home|root|var|tmp|private))[^\s'",;()]+/g, (match) => {
    return rootDir ? (path.relative(rootDir, match).replace(/\\/g, '/') || '.') : path.basename(match);
  });

  return msg;
}

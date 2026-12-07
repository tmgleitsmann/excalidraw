// Runs inside the networkless container. The test harness imports the same
// sequence with harmless local fixture executables; production accepts no
// overrides for the tool or source directory.
import { spawnSync } from 'node:child_process';
import { closeSync, constants, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

function digest(path) {
  if (realpathSync(path) !== path || !lstatSync(path).isFile()) throw new Error('Invalid fixture');
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function checkedReport(path, testFile, expectedCaseDigest) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const s = fstatSync(fd);
    if (!s.isFile() || s.nlink !== 1 || s.size <= 0 || s.size > 1024 * 1024) throw new Error('Invalid report');
    const r = JSON.parse(readFileSync(fd, 'utf8'));
    const f = r.testResults?.[0];
    const a = f?.assertionResults?.[0];
    if (r.success !== true || r.numTotalTests !== 1 || r.numPassedTests !== 1 ||
        r.numFailedTests !== 0 || r.numPendingTests !== 0 || r.numTodoTests !== 0 ||
        r.numFailedTestSuites !== 0 || r.numPendingTestSuites !== 0 ||
        !Array.isArray(r.testResults) || r.testResults.length !== 1 ||
        f?.name !== testFile || f.status !== 'passed' || f.message !== '' ||
        !Array.isArray(f.assertionResults) || f.assertionResults.length !== 1 ||
        !a || a.status !== 'passed' || !Array.isArray(a.failureMessages) || a.failureMessages.length !== 0 ||
        typeof a.fullName !== 'string' || !a.fullName.trim() ||
        typeof a.title !== 'string' || !a.title.trim() || !Array.isArray(a.ancestorTitles) ||
        !a.ancestorTitles.every(t => typeof t === 'string') ||
        a.fullName !== [...a.ancestorTitles, a.title].join(' ') ||
        /[\uD800-\uDFFF]/u.test(a.fullName) ||
        createHash('sha256').update(a.fullName, 'utf8').digest('hex') !== expectedCaseDigest)
      throw new Error('Expected the approved regression to pass');
  } finally { closeSync(fd); }
}

export function runStages(testPath, cwd, pnpm, store, home, expectedCaseDigest) {
  if (typeof expectedCaseDigest !== 'string' || expectedCaseDigest.length !== 64 ||
      /[^0-9a-f]/u.test(expectedCaseDigest)) throw new Error('Invalid approved regression digest');
  if (typeof testPath !== 'string' || testPath.length > 512 ||
      !/^(packages|excalidraw-app)\/([a-zA-Z0-9_][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.test\.tsx?$/u.test(testPath) ||
      !lstatSync(join(cwd, testPath)).isFile()) throw new Error('Invalid test path');
  const env = { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: home, CI: 'true',
    HUSKY: '0', COREPACK_ENABLE_NETWORK: '0', npm_config_offline: 'true',
    // pnpm install has a disposable, writable copy of the preloaded store.
    npm_config_store_dir: store, TMPDIR: '/tmp' };
  const run = (args) => {
    const r = spawnSync(pnpm, args, { cwd, env, stdio: 'ignore' });
    if (r.error || r.signal || r.status !== 0) throw new Error('Validation stage failed');
  };
  const file = join(cwd, testPath);
  const initial = digest(file);
  const unchanged = () => {
    if (digest(file) !== initial) throw new Error('Fixture changed since checkout');
  };
  run(['install', '--frozen-lockfile', '--offline', '--store-dir', store]);
  unchanged();
  const report = join(mkdtempSync(join(home, 'focused-')), 'result.json');
  run(['exec', 'vitest', 'run', testPath, '--reporter=json', `--outputFile=${report}`]);
  checkedReport(report, file, expectedCaseDigest);
  unchanged();
  run(['test:all']);
  unchanged();
}
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 4) process.exit(2);
  runStages(process.argv[2], '/work/src', '/usr/local/bin/pnpm', '/work/store', '/work/home', process.argv[3]);
}

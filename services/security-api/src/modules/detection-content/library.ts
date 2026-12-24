import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { Compiled, parseRule, TestFile } from './engine';

/** One library rule with its test case and manifest facts. */
export interface LibraryRule {
  id: string;
  compiled: Compiled;
  test: TestFile;
  platform: string;
  ruleSha256: string;
  testSha256: string;
}

export interface Library {
  dir: string;
  version: string;
  rules: Map<string, LibraryRule>;
}

/**
 * The detection library directory: DETECTION_LIBRARY_DIR, or
 * `<repo or image root>/content/detections` (the API image copies it to
 * /app/content/detections; from src/ and dist/ alike it is five levels up).
 */
export function libraryDir(): string {
  return path.resolve(process.env.DETECTION_LIBRARY_DIR ?? path.join(__dirname, '../../../../../content/detections'));
}

const sha = (p: string) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');

/**
 * Load and validate the whole library. Fails closed: a missing file, a stale
 * manifest, an invalid rule or a rule without a test case throws, and the
 * caller serves nothing from a broken library.
 */
export function loadLibrary(dir = libraryDir()): Library {
  const manifestPath = path.join(dir, 'library.json');
  if (!fs.existsSync(manifestPath)) throw new Error(`detection library not found at ${dir}`);
  const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (m.format !== 'securityiq.detection-library/v1' || typeof m.version !== 'string' || typeof m.rules !== 'object') {
    throw new Error('library.json is not a securityiq.detection-library/v1 manifest');
  }
  const rules = new Map<string, LibraryRule>();
  for (const [id, e] of Object.entries<any>(m.rules)) {
    const rp = path.join(dir, e.rule), tp = path.join(dir, e.test);
    if (!rp.startsWith(dir + path.sep) || !tp.startsWith(dir + path.sep)) throw new Error(`${id}: manifest path leaves the library`);
    if (!fs.existsSync(tp)) throw new Error(`${id}: no test case (a rule without a test case is not released)`);
    const ruleSha256 = sha(rp), testSha256 = sha(tp);
    if (ruleSha256 !== e.rule_sha256 || testSha256 !== e.test_sha256) throw new Error(`${id}: library.json is stale`);
    const compiled = parseRule(JSON.parse(fs.readFileSync(rp, 'utf8')));
    if (compiled.rule.id !== id) throw new Error(`${id}: file holds rule ${compiled.rule.id}`);
    const test = JSON.parse(fs.readFileSync(tp, 'utf8')) as TestFile;
    if (test.rule !== id || !Array.isArray(test.fire) || !test.fire.length || !Array.isArray(test.benign) || !test.benign.length) {
      throw new Error(`${id}: test case needs at least one fire and one benign sequence`);
    }
    rules.set(id, { id, compiled, test, platform: e.platform, ruleSha256, testSha256 });
  }
  return { dir, version: m.version, rules };
}

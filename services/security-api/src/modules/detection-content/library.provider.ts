import { Injectable, Logger } from '@nestjs/common';
import { checkTestFile, Compiled } from './engine';
import { Library, LibraryRule, loadLibrary } from './library';

export interface RuleTestStatus { passed: boolean; cases: number; failures: string[] }

/**
 * The detection library, loaded once at start and verified on the server:
 * every rule's test case is run through the server evaluator here (the same
 * check CI makes), and a rule whose test fails can never be activated.
 * A library that does not load leaves the module serving nothing, with the
 * reason in `status` (fail closed).
 */
@Injectable()
export class DetectionLibrary {
  private readonly logger = new Logger('detection-content');
  private lib: Library | null = null;
  private error: string | null = null;
  private tests = new Map<string, RuleTestStatus>();

  constructor() { this.reload(); }

  reload(dir?: string) {
    try {
      const lib = loadLibrary(dir);
      const byPlatform = new Map<string, Compiled[]>();
      const sorted = [...lib.rules.values()].sort((a, b) => a.id.localeCompare(b.id));
      for (const r of sorted) for (const p of r.compiled.rule.platforms) byPlatform.set(p, [...(byPlatform.get(p) ?? []), r.compiled]);
      const tests = new Map<string, RuleTestStatus>();
      for (const r of sorted) {
        const failures = checkTestFile(r.compiled, byPlatform.get(r.compiled.rule.platforms[0])!, r.test);
        tests.set(r.id, { passed: failures.length === 0, cases: r.test.fire.length + r.test.benign.length, failures });
      }
      this.lib = lib;
      this.tests = tests;
      this.error = null;
      const failed = [...tests.values()].filter((t) => !t.passed).length;
      this.logger.log(`detection library ${lib.version}: ${lib.rules.size} rules, ${failed} with failing tests`);
    } catch (err) {
      this.lib = null;
      this.error = String((err as Error)?.message ?? err).slice(0, 500);
      this.logger.error(`detection library refused: ${this.error}`);
    }
  }

  get loaded(): boolean { return !!this.lib; }
  get loadError(): string | null { return this.error; }
  get version(): string | null { return this.lib?.version ?? null; }
  rules(): LibraryRule[] { return this.lib ? [...this.lib.rules.values()].sort((a, b) => a.id.localeCompare(b.id)) : []; }
  rule(id: string): LibraryRule | undefined { return this.lib?.rules.get(id); }
  test(id: string): RuleTestStatus { return this.tests.get(id) ?? { passed: false, cases: 0, failures: ['not in the library'] }; }
}

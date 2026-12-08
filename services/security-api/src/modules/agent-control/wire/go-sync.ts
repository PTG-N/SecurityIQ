/**
 * Parsers for the Go contract sources, used ONLY by drift tests (Jest spec and
 * the Node self-check). They read command.go / event.go the same way the Go
 * sync test reads the server's action-catalogue.ts: with regular expressions
 * over a known layout, failing loudly when the layout changes.
 */
import type { AgentCommandSpec, AgentCommandType, ParamKind } from './catalogue';

function constMap(src: string, goType: string): Map<string, string> {
  const out = new Map<string, string>();
  const re = new RegExp(`^\\s*([A-Za-z0-9_]+)\\s+${goType}\\s*=\\s*"([^"]*)"`, 'gm');
  for (const m of src.matchAll(re)) out.set(m[1], m[2]);
  return out;
}

/** Parse `var catalogue = map[Type]Spec{ … }` from command.go. */
export function parseGoCatalogue(src: string): AgentCommandSpec[] {
  const types = constMap(src, 'Type');
  const kinds = constMap(src, 'ParamKind');
  const block = src.match(/var catalogue = map\[Type\]Spec\{([\s\S]*?)\n\}/);
  if (!block) throw new Error('catalogue block not found in command.go');
  if (types.size === 0 || kinds.size === 0) throw new Error('Type/ParamKind constants not found in command.go');

  // Each entry starts with `Name: {Type: Name` — split on those starts.
  const starts = [...block[1].matchAll(/(?:^|\n)\s*([A-Za-z0-9_]+):\s*\{Type:\s*([A-Za-z0-9_]+)/g)];
  if (starts.length === 0) throw new Error('no catalogue entries parsed from command.go');
  const specs: AgentCommandSpec[] = [];
  for (let i = 0; i < starts.length; i++) {
    const from = starts[i].index ?? 0;
    const to = i + 1 < starts.length ? (starts[i + 1].index ?? block[1].length) : block[1].length;
    const body = block[1].slice(from, to);
    const typeName = types.get(starts[i][2]);
    if (!typeName) throw new Error(`unknown Type constant ${starts[i][2]}`);
    const params = [...body.matchAll(/\{"([^"]+)",\s*([A-Za-z0-9_]+),\s*(true|false)\}/g)].map((m) => {
      const kind = kinds.get(m[2]);
      if (!kind) throw new Error(`unknown ParamKind constant ${m[2]}`);
      return { name: m[1], kind: kind as ParamKind, required: m[3] === 'true' };
    });
    const reversedBy = body.match(/ReversedBy:\s*([A-Za-z0-9_]+)/);
    specs.push({
      type: typeName as AgentCommandType,
      params,
      needsApproval: /NeedsApproval:\s*true/.test(body),
      reversible: /Reversible:\s*true/.test(body),
      ...(reversedBy ? { reversedBy: types.get(reversedBy[1]) as AgentCommandType } : {}),
    });
  }
  return specs;
}

/** The regexes command.go's checkKind uses, by ParamKind constant name. */
export function parseGoParamRegexes(src: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of src.matchAll(/(\w+Re)\s*=\s*regexp\.MustCompile\(`([^`]*)`\)/g)) out[m[1]] = m[2];
  return out;
}

/** Event types from event.go: the values of `Type = "..."` constants that appear in knownTypes. */
export function parseGoEventTypes(src: string): string[] {
  const types = constMap(src, 'Type');
  const known = src.match(/var knownTypes = map\[Type\]bool\{([\s\S]*?)\n\}/);
  if (!known) throw new Error('knownTypes block not found in event.go');
  const names = [...known[1].matchAll(/([A-Za-z0-9_]+):\s*true/g)].map((m) => {
    const v = types.get(m[1]);
    if (!v) throw new Error(`unknown Type constant ${m[1]}`);
    return v;
  });
  return names.sort();
}

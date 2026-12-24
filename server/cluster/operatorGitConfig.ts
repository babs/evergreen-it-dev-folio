/**
 * The few settings Git keeps from the operator's global config file in cluster modes, where `gitExec.ts` hides that file.
 * Apart from `gitExec.ts` so that the choke point itself stays free of raw fs access (spaceFsGuard.test.ts).
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

const OPERATOR_CONFIG_MAX_BYTES = 256 * 1024;
export const OPERATOR_CONFIG_KEYS = new Map([
  ['safe.directory', 'safe.directory'],
  ['http.sslcainfo', 'http.sslCAInfo'],
  ['http.sslcapath', 'http.sslCAPath'],
]);
const CONFIG_ESCAPES: Record<string, string> = { n: '\n', t: '\t', b: '\b' };
/** What Git takes for a space inside a line. `\s` has more, and would turn a refused path into `*`. */
const isGitSpace = (c: string) => c === ' ' || c === '\t' || c === '\r';
const trimGitStart = (line: string) => line.replace(/^[ \t\r]+/, '');

/** Reads only OPERATOR_CONFIG_KEYS from gitconfig text; subsections and includes are ignored. */
function parseOperatorGitConfig(text: string): Array<readonly [string, string]> {
  const entries: Array<readonly [string, string]> = [];
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  let section = '';
  for (let i = 0; i < lines.length; i++) {
    let line = trimGitStart(lines[i]!);
    while (line.startsWith('[')) {
      const header = /^\[([A-Za-z0-9.-]*)([ \t\r]+"(?:[^"\\]|\\.)*")?\]/s.exec(line);
      const validHeader = header !== null && (header[1]!.length > 0 || Boolean(header[2]));
      section = validHeader && !header[2] ? header[1]!.toLowerCase() : '';
      line = validHeader ? trimGitStart(line.slice(header[0].length)) : '';
    }
    const kv = /^([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:=(.*))?/s.exec(line);
    if (!kv) continue;
    // Every value is read to its end, wanted or not: a continuation line of another key must not pass for a setting.
    // Without `=` the value is empty: for `safe.directory` Git then forgets the entries above, `*` included.
    let raw = kv[2] ?? '';
    let value = '';
    let keep = 0;
    let quoted = false;
    for (let j = 0; j < raw.length; j++) {
      const c = raw[j]!;
      if (c === '\\') {
        if (j === raw.length - 1) {
          raw = lines[++i] ?? '';
          j = -1;
          keep = value.length;
          continue;
        }
        const esc = raw[++j]!;
        value += CONFIG_ESCAPES[esc] ?? esc;
        keep = value.length;
      } else if (c === '"') {
        quoted = !quoted;
        keep = value.length;
      } else if (!quoted && (c === '#' || c === ';')) {
        break;
      } else if (value || quoted || !isGitSpace(c)) {
        value += c;
        if (quoted || !isGitSpace(c)) keep = value.length;
      }
    }
    const key = OPERATOR_CONFIG_KEYS.get(`${section}.${kv[1]!.toLowerCase()}`);
    if (key) entries.push([key, value.slice(0, keep)]);
  }
  return entries;
}

/** The operator's CA and `safe.directory` settings from the global config files Git itself would read. */
export function operatorGlobalGitConfig(): Array<readonly [string, string]> {
  const { GIT_CONFIG_GLOBAL: globalFile, XDG_CONFIG_HOME: xdg, HOME: home } = process.env;
  const xdgDir = xdg || (home && path.join(home, '.config'));
  const files = globalFile !== undefined ? [globalFile] : [xdgDir && path.join(xdgDir, 'git', 'config'), home && path.join(home, '.gitconfig')];
  return files.flatMap((file) => {
    if (!file) return [];
    try {
      const stat = fs.statSync(file);
      if (!stat.isFile() || stat.size > OPERATOR_CONFIG_MAX_BYTES) return [];
      // Git expands `~/` itself, but its HOME is /nonexistent here.
      return parseOperatorGitConfig(fs.readFileSync(file, 'utf8')).map(([key, value]) => [key, home ? value.replace(/^~(?=\/)/, () => home) : value] as const);
    } catch {
      return [];
    }
  });
}

// What the end-to-end tests have to know about the system they run on (Windows, Linux, macOS).
// No dependencies.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const win = process.platform === 'win32', mac = process.platform === 'darwin', linux = process.platform === 'linux';
/** A program's file name: "wardend.exe" on Windows, "wardend" elsewhere. */
export const exe = name => (win ? `${name}.exe` : name);
/** Whether `image`, the path of a program in the record, is this program of AgentWarden or a tool. */
export const isProgram = (image, name) => path.basename(String(image || '')).toLowerCase() === exe(name).toLowerCase();
/** How the record names the sandbox of this system. */
export const ISOLATION = win ? 'appcontainer:no-capabilities' : mac ? 'macos:seatbelt' : 'linux:namespaces+seccomp';
/** The system's name in a sentence. */
export const SYSTEM = win ? 'Windows' : mac ? 'macOS' : 'Linux';

/**
 * Whether `dir` is inside the temp folder. The tests empty folders they are given; a typo must
 * never point that at somebody's files. Links are resolved first: on macOS the temp folder is
 * named /var/folders/... and is really /private/var/folders/....
 */
export function inTemp(dir) {
  const real = p => { try { return fs.realpathSync.native(p); } catch { const up = path.dirname(p); return up === p ? p : path.join(real(up), path.basename(p)); } };
  const rel = path.relative(real(os.tmpdir()), real(path.resolve(dir)));
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

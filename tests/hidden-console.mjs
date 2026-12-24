// Runs a full-screen console program the way a person sees it, but without a window: inside
// a Windows pseudo console. A test types into it and reads its screen as text.
//
//   const t = hiddenConsole({ exe, args: '', cwd, env, scratch });
//   await t.shows(/Ready/);  t.type('hello\r');  console.log(t.text());  await t.close();
//
// Windows only, no dependencies. Node has no call for a pseudo console, so a small
// PowerShell script (below, written to `scratch`) opens it and passes the bytes through:
// its input is what is typed, its output is what the program draws. The program and
// everything it starts are in a job that ends with that script, so nothing is left behind.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

const HOST = String.raw`
$ErrorActionPreference = 'Stop'
# (By its path: with many modules on the PC and a new home folder, PowerShell needs half a minute to find Add-Type.)
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Text; using System.Threading;
using Microsoft.Win32.SafeHandles;
public static class HiddenConsole {
  [StructLayout(LayoutKind.Sequential)] struct Size { public short X, Y; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct Startup { public int cb; public string r1, desktop, title; public int x, y, w, h, cw, ch, fill, flags; public short show, r2; public IntPtr r3, i, o, e; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupEx { public Startup s; public IntPtr list; }
  [StructLayout(LayoutKind.Sequential)] struct Info { public IntPtr process, thread; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] struct Limits { public long t1, t2; public uint flags; public UIntPtr m1, m2; public uint n; public UIntPtr affinity; public uint c1, c2; public ulong i1, i2, i3, i4, i5, i6; public UIntPtr l1, l2, l3, l4; }
  [DllImport("kernel32.dll")] static extern int CreatePseudoConsole(Size size, SafeFileHandle i, SafeFileHandle o, uint flags, out IntPtr console);
  [DllImport("kernel32.dll")] static extern void ClosePseudoConsole(IntPtr console);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, IntPtr security, int size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder line, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref StartupEx si, out Info info);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr h);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr security, string name);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int what, ref Limits limits, int size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr job, uint code);
  static void Must(bool ok, string what) { if (!ok) throw new Exception(what + " failed: " + Marshal.GetLastWin32Error()); }
  static void Copy(Stream from, Stream to) { byte[] b = new byte[8192]; int n; while ((n = from.Read(b, 0, b.Length)) > 0) { to.Write(b, 0, n); to.Flush(); } }
  static Thread Run(ThreadStart work) { Thread t = new Thread(work); t.IsBackground = true; t.Start(); return t; }
  public static int Start(string exe, string args, string cwd, short cols, short rows) {
    SafeFileHandle inRead, inWrite, outRead, outWrite; IntPtr console;
    Must(CreatePipe(out inRead, out inWrite, IntPtr.Zero, 0), "CreatePipe"); Must(CreatePipe(out outRead, out outWrite, IntPtr.Zero, 0), "CreatePipe");
    int hr = CreatePseudoConsole(new Size { X = cols, Y = rows }, inRead, outWrite, 0, out console);
    if (hr != 0) throw new Exception("CreatePseudoConsole failed: " + hr);
    inRead.Dispose(); outWrite.Dispose();
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    StartupEx si = new StartupEx(); si.s.cb = Marshal.SizeOf(typeof(StartupEx)); si.s.flags = 0x100; si.list = Marshal.AllocHGlobal(size);
    Must(InitializeProcThreadAttributeList(si.list, 1, 0, ref size), "InitializeProcThreadAttributeList");
    Must(UpdateProcThreadAttribute(si.list, 0, (IntPtr)0x00020016, console, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero), "UpdateProcThreadAttribute");
    IntPtr job = CreateJobObjectW(IntPtr.Zero, null); Limits limits = new Limits(); limits.flags = 0x2000; // ends with this process
    Must(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(Limits))), "SetInformationJobObject");
    Info info; // started paused (4), with the list above (0x80000), and let go once it is in the job
    Must(CreateProcessW(exe, new StringBuilder("\"" + exe + "\" " + args), IntPtr.Zero, IntPtr.Zero, false, 0x80004, IntPtr.Zero, cwd, ref si, out info), "CreateProcess");
    Must(AssignProcessToJobObject(job, info.process), "AssignProcessToJobObject"); ResumeThread(info.thread);
    Thread drawn = Run(() => { try { Copy(new FileStream(outRead, FileAccess.Read), Console.OpenStandardOutput()); } catch { } });
    Run(() => { try { Copy(Console.OpenStandardInput(), new FileStream(inWrite, FileAccess.Write)); } catch { } TerminateJobObject(job, 1); });
    WaitForSingleObject(info.process, 0xFFFFFFFF); uint code; GetExitCodeProcess(info.process, out code);
    TerminateJobObject(job, 0); ClosePseudoConsole(console); drawn.Join(2000);
    return (int)code;
  }
}
'@
exit [HiddenConsole]::Start($env:HC_EXE, $env:HC_ARGS, $env:HC_CWD, [int16]$env:HC_COLS, [int16]$env:HC_ROWS)
`;

/** A small terminal: enough of the escape sequences to know what stands on the screen. */
class Screen {
  constructor(cols, rows) {
    Object.assign(this, { cols, rows, x: 0, y: 0, top: 0, bottom: rows - 1, left: '', questions: [], bytes: new TextDecoder('utf-8') });
    this.grid = Array.from({ length: rows }, () => this.blank());
  }
  blank() { return Array(this.cols).fill(' '); }
  text() { return this.grid.map(r => r.join('').trimEnd()).join('\n').trimEnd(); }
  /** Takes row `from` out and puts an empty one in at `to`. */
  shift(from, to) { this.grid.splice(from, 1); this.grid.splice(to, 0, this.blank()); }
  newline() { if (this.y === this.bottom) this.shift(this.top, this.bottom); else this.y = Math.min(this.rows - 1, this.y + 1); }
  feed(chunk) {
    const s = this.left + this.bytes.decode(chunk, { stream: true });
    let i = 0;
    while (i < s.length) {
      const c = s[i];
      if (c === '\x1b') {
        const rest = s.slice(i, i + 4096);
        const m = /^\x1b\[([?<>=]*)([\d;:]*)([ -/]*)([@-~])/.exec(rest);
        if (m) { if (!m[1] && !m[3]) this.control(m[2], m[4]); i += m[0].length; continue; }
        const skip = /^\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|[P_^X][^\x1b]*\x1b\\|[()*+ #][0-9A-Za-z])/.exec(rest);
        if (skip) { i += skip[0].length; continue; }
        // Not all of it is here yet.
        if (rest.length < 4096 && /^\x1b(?:$|[[\]P_^X()*+ #])/.test(rest)) break;
        if (rest[1] === 'M') { if (this.y === this.top) this.shift(this.bottom, this.top); else this.y = Math.max(0, this.y - 1); }
        i += 2;
        continue;
      }
      if (c === '\r') this.x = 0;
      else if (c === '\n') this.newline();
      else if (c === '\b') this.x = Math.max(0, this.x - 1);
      else if (c === '\t') this.x = Math.min(this.cols - 1, (this.x | 7) + 1);
      else if (c >= ' ') {
        const letter = String.fromCodePoint(s.codePointAt(i));
        if (this.x >= this.cols) { this.x = 0; this.newline(); }
        this.grid[this.y][this.x++] = letter;
        i += letter.length;
        continue;
      }
      i++;
    }
    this.left = s.slice(i);
  }
  control(params, k) {
    const p = params.split(';').map(v => parseInt(v, 10));
    const n = Math.max(1, p[0] || 1), row = this.grid[this.y];
    const clear = (r, from, to) => r.fill(' ', from, to);
    if (k === 'H' || k === 'f') { this.y = Math.min(this.rows, n) - 1; this.x = Math.min(this.cols, Math.max(1, p[1] || 1)) - 1; }
    else if (k === 'A') this.y = Math.max(0, this.y - n);
    else if (k === 'B') this.y = Math.min(this.rows - 1, this.y + n);
    else if (k === 'C') this.x = Math.min(this.cols - 1, this.x + n);
    else if (k === 'D') this.x = Math.max(0, this.x - n);
    else if (k === 'G') this.x = Math.min(this.cols, n) - 1;
    else if (k === 'd') this.y = Math.min(this.rows, n) - 1;
    else if (k === 'K') clear(row, p[0] ? 0 : this.x, p[0] === 1 ? this.x + 1 : this.cols);
    else if (k === 'J') {
      if (p[0] >= 2) this.grid.forEach(r => clear(r));
      else if (p[0] === 1) { clear(row, 0, this.x + 1); this.grid.slice(0, this.y).forEach(r => clear(r)); }
      else { clear(row, this.x); this.grid.slice(this.y + 1).forEach(r => clear(r)); }
    }
    else if (k === 'X') clear(row, this.x, Math.min(this.cols, this.x + n));
    else if (k === 'P') { row.splice(this.x, n); while (row.length < this.cols) row.push(' '); }
    else if (k === '@') { row.splice(this.x, 0, ...Array(n).fill(' ')); row.length = this.cols; }
    else if (k === 'L') for (let j = 0; j < n; j++) this.shift(this.bottom, this.y);
    else if (k === 'M') for (let j = 0; j < n; j++) this.shift(this.y, this.bottom);
    else if (k === 'S') for (let j = 0; j < n; j++) this.shift(this.top, this.bottom);
    else if (k === 'T') for (let j = 0; j < n; j++) this.shift(this.bottom, this.top);
    else if (k === 'r') { this.top = n - 1; this.bottom = Math.min(this.rows, p[1] || this.rows) - 1; this.x = this.y = 0; }
    else if (k === 'n' && p[0] === 6) this.questions.push('where');
    else if (k === 'c') this.questions.push('what');
  }
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

export function hiddenConsole({ exe, args = '', cwd, env, scratch, cols = 110, rows = 40 }) {
  const host = path.join(scratch, 'hidden-console.ps1');
  fs.writeFileSync(host, '\ufeff' + HOST);
  const c = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', host], {
    env: { ...env, HC_EXE: path.resolve(exe), HC_ARGS: args, HC_CWD: cwd, HC_COLS: String(cols), HC_ROWS: String(rows) }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  });
  const screen = new Screen(cols, rows);
  let errors = '', last = Date.now();
  c.stdin.on('error', () => { /* it ended */ });
  c.stderr.on('data', d => { errors += d; });
  c.stdout.on('data', d => {
    last = Date.now();
    screen.feed(d);
    // A program may ask its terminal where the cursor is and what kind of terminal it is.
    for (const q of screen.questions.splice(0)) c.stdin.write(q === 'where' ? `\x1b[${screen.y + 1};${screen.x + 1}R` : '\x1b[?62;22c');
  });
  const ended = new Promise(r => c.once('exit', r));
  return {
    pid: c.pid,
    ended,
    errors: () => errors,
    text: () => screen.text(),
    type: keys => c.stdin.write(keys),
    /** Waits until the screen matches. False: it did not in time. */
    async shows(what, ms = 20000) {
      for (const until = Date.now() + ms; Date.now() < until; await sleep(50)) if (what.test(screen.text())) return true;
      return false;
    },
    /** Waits until nothing has been drawn for a moment. */
    async calm(ms = 500, atMost = 8000) {
      for (const until = Date.now() + atMost; Date.now() < until && Date.now() - last < ms;) await sleep(50);
    },
    /** Types a line and presses Enter once the line stands on the screen: an Enter that comes too
     *  soon counts as part of a pasted text, or is lost. False: the line never showed. */
    async enter(line, ms = 20000) {
      const plain = text => text.replace(/\s+/g, ''); // a long line is wrapped
      c.stdin.write(line);
      let shown = false;
      for (const until = Date.now() + ms; !shown && Date.now() < until;) { await sleep(50); shown = plain(screen.text()).includes(plain(line)); }
      await this.calm(300);
      c.stdin.write('\r');
      return shown;
    },
    /** Ends the program, if it still runs, and everything it started. */
    async close() {
      c.stdin.end();
      const timer = setTimeout(() => c.kill(), 5000);
      await ended;
      clearTimeout(timer);
    },
  };
}

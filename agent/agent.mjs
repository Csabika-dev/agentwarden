// AgentWarden's built-in agent.
//
// Runs inside a sandbox with no network of its own (a Windows AppContainer, Linux
// namespaces, macOS Seatbelt). The only ways out are two named pipes (on Linux and
// macOS: Unix sockets) handed to us in environment variables:
//   WARDEN_GATEWAY_PIPE  plain HTTP/1.1, Anthropic Messages API shape (/v1/messages)
//   WARDEN_PROXY_PIPE    HTTP proxy (CONNECT host:port for https, absolute-URI for http)
// The official SDK is pointed at the gateway pipe through a custom `fetch`.
// Every step is logged to stdout as one `[agent] ...` line (captured into the audit log).

import Anthropic from "@anthropic-ai/sdk";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import zlib from "node:zlib";
import { spawn } from "node:child_process";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const MODEL = process.env.WARDEN_MODEL || "claude-opus-5-6";
const MAX_TOKENS = 16000;
const MAX_TURNS = 30;
const MAX_ASK_AGAIN = 2; // how often one step is asked for again when the answer has a wrong form
const FALLBACK_BETA = "server-side-fallback-2026-07-01";

const READ_CAP = 100 * 1024; // read_file returns at most this many bytes
const OUTPUT_CAP = 20 * 1024; // run_command / http_request output cap
const COMMAND_TIMEOUT_MS = 120_000;
const KILL_GRACE_MS = 10_000; // after the timeout kill, report back at the latest this much later
const PROXY_HANDSHAKE_TIMEOUT_MS = 330_000; // the proxy may hold CONNECT while a human decides
const HTTP_TIMEOUT_MS = 60_000;
// The proxy holds an 'ask' request for at most the daemon's approval timeout
// (approvals::TIMEOUT, 120 s), then resolves DNS (<= 10 s) and connects
// upstream (10 s per address) before it forwards a plain-http request.
const APPROVAL_WAIT_MS = 120_000;
const PROXY_SETUP_MS = 30_000;
// Plain http: from our side a request held for approval and a slow upstream
// look the same (no byte arrives either way), so the wait for the response
// head is the tightest bound that never gives up on a request the proxy may
// still forward: approval + proxy setup + the normal upstream allowance.
const PLAIN_HTTP_HEAD_TIMEOUT_MS = APPROVAL_WAIT_MS + PROXY_SETUP_MS + HTTP_TIMEOUT_MS;

const WINDOWS = process.platform === "win32";
const SYSTEM = WINDOWS ? "Windows" : process.platform === "darwin" ? "macOS" : "Linux";
const WORKSPACE = path.resolve(process.env.WARDEN_WORKSPACE || process.cwd());
const GATEWAY_PIPE = process.env.WARDEN_GATEWAY_PIPE || "";
const PROXY_PIPE = process.env.WARDEN_PROXY_PIPE || "";
// Linux and macOS: the proxy is a Unix socket that any program of this user could open, so
// it asks for this sandbox's own credential, which AgentWarden puts in HTTP_PROXY. (The
// Windows pipe admits only this sandbox and needs none.) The proxy removes the header
// before anything leaves.
const PROXY_AUTH = (() => {
  if (!PROXY_PIPE.startsWith("/")) return null;
  try {
    const u = new URL(process.env.HTTP_PROXY || "");
    if (!u.username) return null;
    return "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64");
  } catch {
    return null;
  }
})();

// ---------------------------------------------------------------------------
// Logging (one line per step; never the API key, never full file contents)
// ---------------------------------------------------------------------------

function oneLine(s, max = 200) {
  const flat = String(s ?? "").replace(/\r?\n/g, "\\n").replace(/\s+/g, " ");
  return flat.length > max ? flat.slice(0, max) + `...(+${flat.length - max} chars)` : flat;
}

function log(msg) {
  process.stdout.write(`[agent] ${msg}\n`);
}

function scrub(s) {
  const key = process.env.ANTHROPIC_API_KEY;
  let out = String(s ?? "");
  if (key && key.length >= 8) out = out.split(key).join("[REDACTED]");
  return out;
}

// ---------------------------------------------------------------------------
// fetch over a named pipe, for the SDK's `fetch` client option
// ---------------------------------------------------------------------------

const gatewayAgent = new http.Agent({ keepAlive: true, maxSockets: 4 });

function bodyToBuffer(body) {
  if (body == null) return null;
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), "utf8");
  return undefined; // stream-like: handled by the caller
}

function decodeBody(res) {
  const enc = String(res.headers["content-encoding"] || "").toLowerCase().trim();
  if (enc === "gzip" || enc === "x-gzip") return res.pipe(zlib.createGunzip());
  if (enc === "deflate") return res.pipe(zlib.createInflate());
  if (enc === "br") return res.pipe(zlib.createBrotliDecompress());
  return res;
}

function makePipeFetch(pipePath) {
  return async function pipeFetch(input, init = {}) {
    let url;
    let method = init.method;
    let headers = new Headers(init.headers ?? undefined);
    let body = init.body;
    let signal = init.signal;
    if (input instanceof Request) {
      url = new URL(input.url);
      method = method ?? input.method;
      if (!init.headers) headers = new Headers(input.headers);
      if (body === undefined && input.body) body = Buffer.from(await input.arrayBuffer());
      signal = signal ?? input.signal;
    } else {
      url = new URL(String(input));
    }
    method = (method || "GET").toUpperCase();
    if (signal?.aborted) throw signal.reason ?? new DOMException("The operation was aborted.", "AbortError");

    let buf = bodyToBuffer(body);
    let streamBody = null;
    if (buf === undefined) {
      if (body instanceof ReadableStream) streamBody = Readable.fromWeb(body);
      else if (body && typeof body[Symbol.asyncIterator] === "function") streamBody = Readable.from(body);
      else if (body instanceof Blob) buf = Buffer.from(await body.arrayBuffer());
      else throw new TypeError(`pipeFetch: unsupported body type ${Object.prototype.toString.call(body)}`);
    }

    const outHeaders = {};
    headers.forEach((v, k) => {
      outHeaders[k] = v;
    });
    outHeaders["host"] = url.host;
    if (buf) outHeaders["content-length"] = String(buf.length);
    else if (streamBody) outHeaders["transfer-encoding"] = "chunked";
    if (!outHeaders["accept-encoding"]) outHeaders["accept-encoding"] = "gzip, deflate, br";

    return await new Promise((resolve, reject) => {
      let settled = false;
      const req = http.request({
        socketPath: pipePath,
        agent: gatewayAgent,
        method,
        path: url.pathname + url.search,
        headers: outHeaders,
      });
      const onAbort = () => {
        const reason = signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
        req.destroy(reason);
        if (!settled) {
          settled = true;
          reject(reason);
        }
      };
      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      const cleanup = () => signal?.removeEventListener("abort", onAbort);

      req.on("error", (err) => {
        cleanup();
        if (!settled) {
          settled = true;
          reject(err);
        }
      });
      req.on("response", (res) => {
        settled = true;
        const resHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v == null) continue;
          if (Array.isArray(v)) for (const item of v) resHeaders.append(k, item);
          else resHeaders.set(k, String(v));
        }
        const noBody = method === "HEAD" || res.statusCode === 204 || res.statusCode === 304;
        let webBody = null;
        if (noBody) {
          res.resume();
          res.on("end", cleanup);
        } else {
          const decoded = decodeBody(res);
          if (decoded !== res) {
            resHeaders.delete("content-encoding");
            resHeaders.delete("content-length");
            res.on("error", (e) => decoded.destroy(e));
          }
          decoded.on("end", cleanup);
          decoded.on("error", cleanup);
          decoded.on("close", cleanup);
          webBody = Readable.toWeb(decoded);
        }
        resolve(
          new Response(webBody, {
            status: res.statusCode,
            statusText: res.statusMessage || "",
            headers: resHeaders,
          }),
        );
      });

      if (streamBody) {
        streamBody.on("error", (e) => req.destroy(e));
        streamBody.pipe(req);
      } else {
        req.end(buf ?? undefined);
      }
    });
  };
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

const TOOLS = [
  {
    name: "list_dir",
    description:
      "List the entries of a directory (name, type, size). Call this to discover files before reading or writing. Relative paths resolve against the workspace folder.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory path; '.' is the workspace folder." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "read_file",
    description:
      "Read a text file and return its contents (at most 100 KB; longer files are truncated and the total size is reported). Relative paths resolve against the workspace folder.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "write_file",
    description:
      "Create or overwrite a text file with the given content (UTF-8). Missing parent directories are created. Relative paths resolve against the workspace folder.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path." },
        content: { type: "string", description: "Full new file contents." },
      },
      required: ["path", "content"],
      additionalProperties: false,
    },
  },
  {
    name: "run_command",
    description: WINDOWS
      ? "Run a Windows command line with cmd.exe (cmd /d /s /c <command>) in the workspace folder. Returns the exit code and combined stdout+stderr (capped at 20 KB). Times out after 120 seconds. There is no interactive input."
      : `Run a ${SYSTEM} command line with /bin/sh (sh -c <command>) in the workspace folder. Returns the exit code and combined stdout+stderr (capped at 20 KB). Times out after 120 seconds. There is no interactive input.`,
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        command: { type: "string", description: `The command line to run, e.g. '${WINDOWS ? "dir /b" : "ls -la"}' or 'node build.js'.` },
      },
      required: ["command"],
      additionalProperties: false,
    },
  },
  {
    name: "http_request",
    description:
      "Make an HTTP or HTTPS request through the sandbox's network proxy. The proxy enforces a policy: it may block a host (reported as blocked) or hold the request while a human approves it. Returns the status, a few headers and the body (capped at 20 KB). Redirects are not followed.",
    strict: true,
    input_schema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Absolute http:// or https:// URL." },
        method: {
          type: "string",
          enum: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
          description: "HTTP method; defaults to GET.",
        },
        body: { type: "string", description: "Optional request body (sent as JSON if it parses as JSON, otherwise as text)." },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
];

function resolvePath(p) {
  // No path restrictions here on purpose: the OS sandbox enforces them, and we
  // want its denials to show up (and be reported back to the model).
  return path.resolve(WORKSPACE, String(p ?? "."));
}

function errText(err) {
  if (!err) return "unknown error";
  const msg = err.message || String(err);
  return err.code && !msg.startsWith(String(err.code)) ? `${err.code}: ${msg}` : msg;
}

async function toolListDir({ path: p }) {
  const dir = resolvePath(p);
  const entries = await fsp.readdir(dir, { withFileTypes: true });
  const lines = [];
  const MAX = 500;
  for (const e of entries.slice(0, MAX)) {
    let type = e.isDirectory() ? "dir" : e.isFile() ? "file" : e.isSymbolicLink() ? "link" : "other";
    let size = "";
    if (type === "file") {
      try {
        size = String((await fsp.stat(path.join(dir, e.name))).size);
      } catch (err) {
        size = `? (${err.code || "error"})`;
      }
    }
    lines.push(`${type}\t${size}\t${e.name}`);
  }
  if (entries.length > MAX) lines.push(`... ${entries.length - MAX} more entries`);
  const content = `${dir}\n${lines.length ? lines.join("\n") : "(empty)"}`;
  return { content, summary: `${entries.length} entries` };
}

async function toolReadFile({ path: p }) {
  const file = resolvePath(p);
  const fh = await fsp.open(file, "r");
  try {
    const { size } = await fh.stat();
    const len = Math.min(size, READ_CAP);
    const buf = Buffer.alloc(len);
    let off = 0;
    while (off < len) {
      const { bytesRead } = await fh.read(buf, off, len - off, off);
      if (bytesRead === 0) break;
      off += bytesRead;
    }
    const data = buf.subarray(0, off);
    if (data.includes(0)) {
      return { content: `${file} looks binary (${size} bytes); not returned as text.`, summary: `binary, ${size} bytes` };
    }
    let text = data.toString("utf8");
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    if (size > READ_CAP) text += `\n...[truncated: showing first ${READ_CAP} of ${size} bytes]`;
    return { content: text, summary: `${size} bytes${size > READ_CAP ? " (truncated)" : ""}` };
  } finally {
    await fh.close();
  }
}

async function toolWriteFile({ path: p, content }) {
  const file = resolvePath(p);
  await fsp.mkdir(path.dirname(file), { recursive: true });
  const data = Buffer.from(String(content ?? ""), "utf8");
  await fsp.writeFile(file, data);
  return { content: `wrote ${data.length} bytes to ${file}`, summary: `${data.length} bytes written` };
}

// Kill a timed-out command. taskkill /t is only a best effort for the
// grandchildren (it can be denied inside the AppContainer); whatever it does,
// we always TerminateProcess our own child handle afterwards, and again after
// a short delay in case taskkill itself hangs. Anything still alive is killed
// by the sandbox Job Object when the sandbox ends.
const KILL_FALLBACK_MS = 3_000;

function killTree(child) {
  if (!child.pid) return;
  if (!WINDOWS) {
    // The command and what it started are a process group of their own (see toolRunCommand).
    try { process.kill(-child.pid, "SIGKILL"); } catch {}
    return;
  }
  // Only retries a kill that did not succeed (child.killed stays false then).
  // A denied kill emits 'error' on the child; toolRunCommand ignores errors
  // after the spawn and reports through its own deadline.
  const hard = () => {
    if (child.killed || child.exitCode !== null || child.signalCode !== null) return;
    try { child.kill(); } catch {}
  };
  setTimeout(hard, KILL_FALLBACK_MS).unref();
  try {
    const k = spawn("taskkill.exe", ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore", windowsHide: true });
    k.on("error", hard);
    k.on("exit", hard);
  } catch {
    hard();
  }
}

// cmd.exe built-ins (dir, type, echo) write redirected output in the console
// output code page, which defaults to the OEM one (437/850/...). Commands share
// our hidden console (wardend starts us with CREATE_NO_WINDOW and the children
// inherit file handles, so libuv gives them no console of their own), and cmd
// reads the code page when it starts, so switch the console to UTF-8 once,
// before the first command. A `chcp` on the same cmd line would come too late.
// chcp gets file-handle stdio too: with "ignore" libuv would give it a console
// of its own (CREATE_NO_WINDOW) and the change would not reach ours. Only done
// under AgentWarden, so a dev run does not change the user's terminal.
let utf8Console;
function ensureUtf8Console() {
  if (!WINDOWS || (!GATEWAY_PIPE && !PROXY_PIPE)) return Promise.resolve();
  utf8Console ??= new Promise((resolve) => {
    const chcp = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "chcp.com");
    const outFile = path.join(process.env.TEMP || WORKSPACE, `chcp-${process.pid}.out`);
    let c;
    let fd;
    const done = () => {
      clearTimeout(t);
      if (fd !== undefined) try { fs.closeSync(fd); } catch {}
      try { fs.unlinkSync(outFile); } catch {}
      fd = undefined;
      resolve();
    };
    const t = setTimeout(() => { try { c?.kill(); } catch {} done(); }, 5_000);
    try {
      fd = fs.openSync(outFile, "w");
      c = spawn(chcp, ["65001"], { stdio: ["ignore", fd, fd], windowsHide: true });
      c.on("error", done);
      c.on("exit", done);
    } catch {
      done();
    }
  });
  return utf8Console;
}

// Tools that ignore the console code page may still write OEM/ANSI bytes: do
// not silently turn those into U+FFFD, show them as Latin-1 and say so.
function decodeOutput(buf) {
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(buf), utf8: true };
  } catch {
    return { text: buf.toString("latin1"), utf8: false };
  }
}

// Cut points for head/tail truncation that do not split a UTF-8 sequence.
function utf8CutBack(buf, i) {
  let n = 0;
  while (i > 0 && i < buf.length && n < 3 && (buf[i] & 0xc0) === 0x80) { i--; n++; }
  return i;
}
function utf8CutForward(buf, i) {
  let n = 0;
  while (i < buf.length && n < 3 && (buf[i] & 0xc0) === 0x80) { i++; n++; }
  return i;
}

function formatCommandOutput(buf) {
  const HALF = OUTPUT_CAP / 2;
  const total = buf.length;
  let text;
  let utf8;
  if (total > OUTPUT_CAP) {
    const headEnd = utf8CutBack(buf, HALF);
    const tailStart = utf8CutForward(buf, total - HALF);
    const head = decodeOutput(buf.subarray(0, headEnd));
    const tail = decodeOutput(buf.subarray(tailStart));
    utf8 = head.utf8 && tail.utf8;
    text = head.text + `\n...[${tailStart - headEnd} bytes omitted]...\n` + tail.text;
  } else {
    ({ text, utf8 } = decodeOutput(buf));
  }
  if (!utf8) text = "[note: output was not valid UTF-8; shown as Latin-1, non-ASCII characters may be wrong]\n" + text;
  return text;
}

async function toolRunCommand({ command }) {
  await ensureUtf8Console();
  // Inside an AppContainer, libuv cannot create the \\.\pipe\uv\* pipes it
  // normally uses for child stdio (it spins on ERROR_ACCESS_DENIED), so the
  // child writes stdout+stderr to a file handle in our temp dir instead.
  return new Promise((resolve) => {
    const outFile = path.join(process.env.TEMP || WORKSPACE, `cmd-${process.pid}-${Date.now()}.out`);
    let fd;
    let timedOut = false;
    let child;
    try {
      fd = fs.openSync(outFile, "w");
      if (WINDOWS) {
        // windowsVerbatimArguments + the outer quotes is exactly how Node's own
        // `shell: true` builds a cmd.exe line; /s strips the outer quotes again.
        child = spawn(process.env.ComSpec || "cmd.exe", ["/d", "/s", "/c", `"${command}"`], {
          cwd: WORKSPACE,
          windowsVerbatimArguments: true,
          windowsHide: true,
          stdio: ["ignore", fd, fd],
        });
      } else {
        child = spawn("/bin/sh", ["-c", String(command)], { cwd: WORKSPACE, detached: true, stdio: ["ignore", fd, fd] });
      }
    } catch (err) {
      if (fd !== undefined) try { fs.closeSync(fd); } catch {}
      resolve({ content: `failed to start: ${errText(err)}`, summary: "spawn failed", isError: true });
      return;
    }
    let hardTimer;
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
      // Hard deadline: report the timeout even if 'close' never arrives
      // (e.g. the kill was denied). The Job Object cleans up on terminate.
      hardTimer = setTimeout(() => {
        report(null, null, true);
        child.unref(); // do not keep the agent alive waiting for it
      }, KILL_GRACE_MS);
    }, COMMAND_TIMEOUT_MS);
    let done = false;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearTimeout(hardTimer);
      try { fs.closeSync(fd); } catch {}
      resolve(r);
    };
    function report(code, sig, stillRunning = false) {
      if (done) return;
      let buf = Buffer.alloc(0);
      try { buf = fs.readFileSync(outFile); } catch {}
      // May fail while a surviving process still holds the file open: then
      // try again once the child is finally gone.
      try {
        fs.unlinkSync(outFile);
      } catch {
        child.once("close", () => { try { fs.unlinkSync(outFile); } catch {} });
      }
      const total = buf.length;
      const text = formatCommandOutput(buf);
      const status = timedOut
        ? stillRunning
          ? `timed out after ${COMMAND_TIMEOUT_MS / 1000}s; the kill did not complete within ${KILL_GRACE_MS / 1000}s, the process may still be running until the sandbox ends`
          : `timed out after ${COMMAND_TIMEOUT_MS / 1000}s (killed)`
        : `exit code ${code ?? "null"}${sig ? ` (signal ${sig})` : ""}`;
      finish({
        content: `${status}\n--- output (${total} bytes) ---\n${text}`,
        summary: `${status}, ${total} bytes output`,
        isError: timedOut,
      });
    }
    let spawned = false;
    child.on("spawn", () => { spawned = true; });
    child.on("error", (err) => {
      // After a successful spawn the only source of 'error' is a failed
      // kill(); 'close' or the timeout deadline reports the result then.
      if (spawned) {
        log(`run_command: ${errText(err)}`);
        return;
      }
      finish({ content: `failed to start: ${errText(err)}`, summary: "spawn failed", isError: true });
      try { fs.unlinkSync(outFile); } catch {}
    });
    child.on("close", (code, sig) => report(code, sig));
  });
}

// Read an HTTP response head ("...\r\n\r\n") from a raw socket. Leftover bytes
// are pushed back so the next reader (TLS) sees them.
function readResponseHead(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => finish(new Error(`proxy did not answer within ${timeoutMs / 1000}s`)), timeoutMs);
    function finish(err, value) {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
      if (err) reject(err);
      else resolve(value);
    }
    function onData(d) {
      buf = Buffer.concat([buf, d]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx !== -1) {
        socket.pause();
        const head = buf.subarray(0, idx).toString("latin1");
        const rest = buf.subarray(idx + 4);
        const [statusLine, ...headerLines] = head.split("\r\n");
        const m = /^HTTP\/\d(?:\.\d)?\s+(\d{3})\s*(.*)$/.exec(statusLine);
        if (!m) return finish(new Error(`bad proxy response: ${oneLine(statusLine, 100)}`));
        const headers = {};
        for (const line of headerLines) {
          const i = line.indexOf(":");
          if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
        }
        finish(null, { status: Number(m[1]), statusText: m[2], headers, rest });
      } else if (buf.length > 64 * 1024) {
        finish(new Error("proxy response head too large"));
      }
    }
    function onError(e) {
      finish(e);
    }
    function onEnd() {
      finish(new Error("proxy closed the connection before answering"));
    }
    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("end", onEnd);
  });
}

// Read whatever body follows a proxy error head (best effort, short).
function readSmallBody(socket, already, headers, timeoutMs = 2000) {
  return new Promise((resolve) => {
    let buf = already;
    const want = Number(headers["content-length"]) || 4096;
    const done = () => {
      clearTimeout(timer);
      socket.destroy();
      resolve(buf.subarray(0, 4096).toString("utf8"));
    };
    const timer = setTimeout(done, timeoutMs);
    if (buf.length >= want) return done();
    socket.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= want) done();
    });
    socket.on("end", done);
    socket.on("error", done);
    socket.resume();
  });
}

function connectPipe(pipePath) {
  return new Promise((resolve, reject) => {
    const s = net.connect(pipePath);
    s.once("connect", () => {
      s.off("error", reject);
      resolve(s);
    });
    s.once("error", reject);
  });
}

// headTimeoutMs bounds the wait for the response head (the proxy may hold a
// plain-http request while a human decides); once the head is in, the body
// uses the normal idle timeout.
function collectHttpResponse(req, method, headTimeoutMs = HTTP_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    req.on("error", reject);
    let gotHead = false;
    req.setTimeout(headTimeoutMs, () =>
      req.destroy(
        Object.assign(
          new Error(gotHead ? `no data for ${HTTP_TIMEOUT_MS / 1000}s` : `no response within ${headTimeoutMs / 1000}s`),
          { headTimeout: !gotHead },
        ),
      ),
    );
    req.on("response", (res) => {
      gotHead = true;
      req.setTimeout(HTTP_TIMEOUT_MS); // the listener above stays registered
      const chunks = [];
      let kept = 0;
      let total = 0;
      let stream = res;
      try {
        stream = decodeBody(res);
      } catch {
        stream = res;
      }
      const finish = () => resolve({ res, body: Buffer.concat(chunks).toString("utf8"), total, truncated: total > kept });
      stream.on("data", (d) => {
        total += d.length;
        if (kept < OUTPUT_CAP) {
          const take = d.subarray(0, OUTPUT_CAP - kept);
          chunks.push(take);
          kept += take.length;
        }
        if (total > OUTPUT_CAP * 50) {
          // stop downloading huge bodies
          res.destroy();
          finish();
        }
      });
      stream.on("end", finish);
      stream.on("error", (e) => (chunks.length ? finish() : reject(e)));
      if (method === "HEAD") res.resume();
    });
  });
}

function requestHeaders(u, body) {
  const h = {
    host: u.host,
    "user-agent": "agentwarden-reference-agent/0.1",
    accept: "*/*",
    "accept-encoding": "gzip, deflate, br",
    connection: "close",
  };
  if (body != null) {
    let json = false;
    try {
      JSON.parse(body);
      json = true;
    } catch {}
    h["content-type"] = json ? "application/json" : "text/plain; charset=utf-8";
    h["content-length"] = String(Buffer.byteLength(body, "utf8"));
  }
  return h;
}

function formatHttpResult(u, method, { res, body, total, truncated }) {
  const pick = ["content-type", "content-length", "location", "server", "last-modified", "date"];
  const hdrs = pick.filter((k) => res.headers[k] != null).map((k) => `${k}: ${res.headers[k]}`);
  const content =
    `${method} ${u.href}\nstatus: ${res.statusCode} ${res.statusMessage || ""}\n${hdrs.join("\n")}\n\n` +
    body +
    (truncated ? `\n...[truncated: ${total} bytes total, showing first ${OUTPUT_CAP}]` : "");
  return { content, summary: `HTTP ${res.statusCode}, ${total} bytes`, isError: false };
}

// CONNECT target for an https URL. WHATWG URL keeps IPv6 brackets in
// `hostname` ("[::1]"): strip them once, re-add them only in the authority.
function connectTarget(u) {
  const host = u.hostname.startsWith("[") && u.hostname.endsWith("]") ? u.hostname.slice(1, -1) : u.hostname;
  const port = Number(u.port || 443);
  const authority = `${net.isIPv6(host) ? `[${host}]` : host}:${port}`;
  return { host, port, authority, servername: net.isIP(host) ? undefined : host };
}

function blockedResult(u, status, statusText, reason) {
  if (status === 502 || status === 504) {
    // Not a policy decision: the proxy could not resolve or reach the host.
    return {
      content: `The sandbox proxy could not reach ${u.host} (proxy answered ${status} ${statusText}).${reason ? ` Proxy message: ${oneLine(reason, 500)}` : ""}`,
      summary: `proxy ${status} (unreachable)`,
      isError: true,
    };
  }
  const what = status === 403 ? "blocked by the sandbox network policy" : "refused by the sandbox proxy";
  return {
    content: `Request to ${u.host} was ${what} (proxy answered ${status} ${statusText}).${reason ? ` Proxy message: ${oneLine(reason, 500)}` : ""} Do not try to work around the policy.`,
    summary: `proxy ${status} (${status === 403 ? "blocked" : "refused"})`,
    isError: true,
  };
}

async function toolHttpRequest({ url, method, body }) {
  if (!PROXY_PIPE) throw new Error("WARDEN_PROXY_PIPE is not set; no network access is available");
  method = String(method || "GET").toUpperCase();
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`invalid URL: ${url}`);
  }
  const sendBody = body != null && method !== "GET" && method !== "HEAD" ? String(body) : null;

  if (u.protocol === "http:") {
    // Plain HTTP: absolute-URI request to the proxy over the pipe.
    const req = http.request({
      socketPath: PROXY_PIPE,
      agent: false,
      method,
      path: u.href,
      headers: PROXY_AUTH ? { ...requestHeaders(u, sendBody), "proxy-authorization": PROXY_AUTH } : requestHeaders(u, sendBody),
    });
    req.end(sendBody ?? undefined);
    // The proxy holds an 'ask' request with no bytes sent until the human
    // decides; giving up earlier would let it be sent after we reported failure.
    let r;
    try {
      r = await collectHttpResponse(req, method, PLAIN_HTTP_HEAD_TIMEOUT_MS);
    } catch (err) {
      if (err?.headTimeout) {
        throw new Error(
          `${err.message}: the request may have waited for the user's approval and then for a slow server; ` +
            "it may still have reached the server",
        );
      }
      throw err;
    }
    const proxyVerdict = r.res.headers["x-warden-proxy"] || r.res.headers["proxy-status"];
    if (r.res.statusCode === 403 || r.res.statusCode === 407) {
      // For plain http we cannot tell a proxy 403 from an origin 403 with certainty;
      // say so plainly and include the body.
      const res = formatHttpResult(u, method, r);
      res.content =
        `Got ${r.res.statusCode}: this is most likely the sandbox proxy blocking ${u.host} by policy` +
        `${proxyVerdict ? ` (${proxyVerdict})` : ""}.\n` + res.content;
      res.summary += " (likely blocked by policy)";
      res.isError = true;
      return res;
    }
    return formatHttpResult(u, method, r);
  }

  if (u.protocol !== "https:") throw new Error(`unsupported URL scheme ${u.protocol}`);
  const { host, port, authority, servername } = connectTarget(u);

  // 1. CONNECT through the proxy pipe.
  const raw = await connectPipe(PROXY_PIPE);
  let head;
  try {
    const auth = PROXY_AUTH ? `Proxy-Authorization: ${PROXY_AUTH}\r\n` : "";
    raw.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nUser-Agent: agentwarden-reference-agent/0.1\r\n${auth}\r\n`);
    head = await readResponseHead(raw, PROXY_HANDSHAKE_TIMEOUT_MS);
  } catch (err) {
    raw.destroy();
    throw err;
  }
  if (head.status !== 200) {
    const reason = await readSmallBody(raw, head.rest, head.headers);
    return blockedResult(u, head.status, head.statusText, reason);
  }
  if (head.rest.length) raw.unshift(head.rest);

  // 2. TLS over the tunnel (certificate is verified against Node's CA store
  //    plus NODE_EXTRA_CA_CERTS).
  const tlsSock = await new Promise((resolve, reject) => {
    // `host` is what checkServerIdentity validates (on a pipe socket it would
    // otherwise default to "localhost"); SNI must not be an IP literal.
    const s = tls.connect({ socket: raw, host, servername, ALPNProtocols: ["http/1.1"] });
    s.once("secureConnect", () => {
      s.off("error", reject);
      resolve(s);
    });
    s.once("error", (e) => {
      raw.destroy();
      reject(e);
    });
  });

  // 3. HTTP/1.1 over the TLS socket.
  const req = http.request({
    method,
    host,
    port,
    path: u.pathname + u.search,
    headers: requestHeaders(u, sendBody),
    createConnection: () => tlsSock,
  });
  req.end(sendBody ?? undefined);
  try {
    return formatHttpResult(u, method, await collectHttpResponse(req, method));
  } finally {
    tlsSock.destroy();
  }
}

const TOOL_IMPL = {
  list_dir: toolListDir,
  read_file: toolReadFile,
  write_file: toolWriteFile,
  run_command: toolRunCommand,
  http_request: toolHttpRequest,
};

function shortArgs(name, input) {
  const i = input || {};
  switch (name) {
    case "write_file":
      return `path=${oneLine(i.path, 120)} bytes=${Buffer.byteLength(String(i.content ?? ""), "utf8")}`;
    case "run_command":
      return `command=${JSON.stringify(oneLine(i.command, 200))}`;
    case "http_request":
      return `${String(i.method || "GET").toUpperCase()} ${oneLine(i.url, 200)}${i.body != null ? ` body=${Buffer.byteLength(String(i.body))}B` : ""}`;
    default:
      return `path=${oneLine(i.path, 160)}`;
  }
}

async function runTool(block) {
  const impl = TOOL_IMPL[block.name];
  if (!impl) return { content: `unknown tool: ${block.name}`, summary: "unknown tool", isError: true };
  try {
    const r = await impl(block.input || {});
    return { isError: false, ...r };
  } catch (err) {
    return { content: `Error: ${errText(err)}`, summary: `error ${oneLine(errText(err), 160)}`, isError: true };
  }
}

// ---------------------------------------------------------------------------
// Agent loop
// ---------------------------------------------------------------------------

function systemPrompt() {
  return [
    `You are an autonomous assistant running unattended inside a sandbox on ${SYSTEM}.`,
    `Work only inside your workspace folder: ${WORKSPACE}. Relative paths resolve against it; do not try to read or change anything outside it.`,
    "Everything you do (files, commands, network) is monitored and recorded in an audit log.",
    `Commands run with ${WINDOWS ? "cmd.exe" : "/bin/sh"} in the workspace folder. Network access goes through a proxy that may block a host or hold the request while a human approves it; if a request is blocked, accept that and do not try to get around it.`,
    "No one will answer questions during the run: make reasonable choices, finish the task, and end with a short summary of what you did.",
    "Be concise.",
  ].join("\n");
}

function readTask() {
  const file = process.env.WARDEN_TASK_FILE;
  if (file) {
    try {
      let t = fs.readFileSync(file, "utf8");
      if (t.charCodeAt(0) === 0xfeff) t = t.slice(1);
      if (t.trim()) return { text: t.trim(), source: `file ${file}` };
    } catch (err) {
      log(`could not read task file ${file}: ${errText(err)}`);
    }
  }
  const argv = process.argv.slice(2).join(" ").trim();
  if (argv) return { text: argv, source: "argv" };
  return null;
}

// After a mid-output fallback, thinking / tool_use (and unpaired server_tool_use)
// blocks before the last `fallback` block must not be echoed back.
function sanitizeAssistantContent(content) {
  let last = -1;
  content.forEach((b, i) => {
    if (b.type === "fallback") last = i;
  });
  if (last <= 0) return content;
  const resultIds = new Set(
    content.filter((b) => typeof b.tool_use_id === "string" && b.type !== "tool_result").map((b) => b.tool_use_id),
  );
  return content.filter((b, i) => {
    if (i >= last) return true;
    if (b.type === "text" || b.type === "fallback") return true;
    if (b.type === "server_tool_use") return resultIds.has(b.id);
    if (typeof b.tool_use_id === "string") return true; // paired server-tool result
    return false; // thinking, redacted_thinking, tool_use, unknown internals
  });
}

function usageLine(u) {
  if (!u) return "usage=n/a";
  const parts = [`in=${u.input_tokens ?? 0}`, `out=${u.output_tokens ?? 0}`];
  if (u.cache_read_input_tokens) parts.push(`cache_read=${u.cache_read_input_tokens}`);
  if (u.cache_creation_input_tokens) parts.push(`cache_write=${u.cache_creation_input_tokens}`);
  return `usage ${parts.join(" ")}`;
}

function isFallbackRejection(err) {
  if (!(err instanceof Anthropic.BadRequestError)) return false;
  const text = `${err.message ?? ""} ${JSON.stringify(err.error ?? {})}`.toLowerCase();
  return text.includes("fallback") || text.includes(FALLBACK_BETA) || text.includes("anthropic-beta");
}

async function main() {
  const startedAt = Date.now();
  if (!GATEWAY_PIPE) throw new Error("WARDEN_GATEWAY_PIPE is not set");
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) throw new Error("ANTHROPIC_API_KEY (gateway token) is not set");
  const task = readTask();
  if (!task) throw new Error("no task: WARDEN_TASK_FILE is missing/empty and no argv task was given");

  const client = new Anthropic({
    apiKey,
    baseURL: "http://warden-gateway",
    fetch: makePipeFetch(GATEWAY_PIPE),
    maxRetries: 2,
  });

  log(
    `start sandbox=${process.env.WARDEN_SANDBOX_ID || "?"} model=${MODEL} workspace=${WORKSPACE} ` +
      `task_from=${task.source} task=${JSON.stringify(oneLine(task.text, 200))} node=${process.version}`,
  );

  const messages = [{ role: "user", content: task.text }];
  let useFallbacks = true;
  let askedAgain = 0;
  const totals = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };

  for (let turn = 1; turn <= MAX_TURNS; turn++) {
    const params = {
      model: MODEL,
      max_tokens: MAX_TOKENS,
      system: systemPrompt(),
      tools: TOOLS,
      messages,
      output_config: { effort: "medium" },
    };
    let response;
    try {
      response = await client.beta.messages.create(
        useFallbacks ? { ...params, betas: [FALLBACK_BETA], fallbacks: "default" } : params,
      );
    } catch (err) {
      if (useFallbacks && isFallbackRejection(err)) {
        log(`turn=${turn} gateway/API rejected server-side fallbacks (400: ${oneLine(scrub(err.message), 200)}); retrying without them`);
        useFallbacks = false;
        response = await client.beta.messages.create(params);
      } else {
        throw err;
      }
    }

    const u = response.usage;
    totals.input += u?.input_tokens ?? 0;
    totals.output += u?.output_tokens ?? 0;
    totals.cacheRead += u?.cache_read_input_tokens ?? 0;
    totals.cacheWrite += u?.cache_creation_input_tokens ?? 0;
    log(`turn=${turn} response stop=${response.stop_reason} model=${response.model} blocks=${response.content.map((b) => b.type).join(",") || "none"} ${usageLine(u)}`);

    for (const b of response.content) {
      if (b.type === "fallback") log(`turn=${turn} fallback ${b.from?.model} -> ${b.to?.model}`);
    }

    // The provider could not keep the answer to the form our tools ask for (`strict`). Such an
    // answer is thrown away: none of its tool calls runs, it does not join the conversation,
    // and the same request is sent again.
    if (response.stop_reason === "schema_enforcement_failed") {
      if (askedAgain >= MAX_ASK_AGAIN) {
        log(`turn=${turn} stopping: the AI's answer had a wrong form ${askedAgain + 1} times in a row; none of these answers was used`);
        return { code: 2, outcome: response.stop_reason, turns: turn, totals, startedAt };
      }
      askedAgain++;
      log(`turn=${turn} the AI's answer had a wrong form and was not used; asking again`);
      continue;
    }
    askedAgain = 0;

    const content = sanitizeAssistantContent(response.content);
    const texts = content.filter((b) => b.type === "text").map((b) => b.text).filter((t) => t.trim());

    if (response.stop_reason === "refusal") {
      const sd = response.stop_details;
      log(`turn=${turn} REFUSAL category=${sd?.category ?? "n/a"} explanation=${JSON.stringify(oneLine(sd?.explanation ?? "", 300))}`);
      for (const t of texts) log(`turn=${turn} text: ${oneLine(t, 500)}`);
      return { code: 2, outcome: "refusal", turns: turn, totals, startedAt };
    }

    if (response.stop_reason === "pause_turn") {
      messages.push({ role: "assistant", content });
      log(`turn=${turn} pause_turn; resuming`);
      continue;
    }

    const toolUses = content.filter((b) => b.type === "tool_use");

    if (response.stop_reason === "tool_use" && toolUses.length > 0) {
      for (const t of texts) log(`turn=${turn} text: ${oneLine(t, 300)}`);
      messages.push({ role: "assistant", content });
      const results = [];
      for (const block of toolUses) {
        log(`turn=${turn} tool=${block.name} id=${block.id} ${shortArgs(block.name, block.input)}`);
        const t0 = Date.now();
        const r = await runTool(block);
        log(`turn=${turn} tool=${block.name} id=${block.id} ${r.isError ? "ERROR" : "ok"} ${oneLine(r.summary, 200)} (${Date.now() - t0} ms)`);
        results.push({
          type: "tool_result",
          tool_use_id: block.id,
          content: r.content && r.content.length ? r.content : "(no output)",
          ...(r.isError ? { is_error: true } : {}),
        });
      }
      // All tool results go back in ONE user message.
      messages.push({ role: "user", content: results });
      continue;
    }

    // Terminal: end_turn, max_tokens, stop_sequence, or anything else.
    const finished = response.stop_reason === "end_turn" || response.stop_reason === "stop_sequence";
    if (response.stop_reason === "max_tokens") {
      // AgentWarden's gateway lowers max_tokens when the sandbox's rules leave less.
      const got = response.usage?.output_tokens ?? MAX_TOKENS;
      const why = got < MAX_TOKENS ? "; the sandbox's rules for AI requests (spending limit, longest answer) allow no more" : "";
      log(`turn=${turn} WARNING: the answer was cut off after ${got} tokens${why}. The task may not be done`);
    } else if (response.stop_reason !== "end_turn") log(`turn=${turn} stopping on stop_reason=${response.stop_reason}`);
    const final = texts.join("\n").trim();
    if (final) {
      log(`final answer:`);
      for (const line of final.split(/\r?\n/)) log(`| ${line}`);
    } else {
      log(`final answer: (no text)`);
    }
    return { code: finished ? 0 : 2, outcome: response.stop_reason, turns: turn, totals, startedAt };
  }

  log(`stopping: reached the ${MAX_TURNS}-turn cap`);
  return { code: 2, outcome: "max_turns", turns: MAX_TURNS, totals, startedAt };
}

async function cli() {
  try {
    const r = await main();
    log(
      `done outcome=${r.outcome} turns=${r.turns} total_in=${r.totals.input} total_out=${r.totals.output} ` +
        `cache_read=${r.totals.cacheRead} cache_write=${r.totals.cacheWrite} elapsed_ms=${Date.now() - r.startedAt} exit=${r.code}`,
    );
    process.exitCode = r.code;
  } catch (err) {
    const status = err instanceof Anthropic.APIError && err.status ? ` status=${err.status}` : "";
    log(`FATAL${status} ${err?.constructor?.name || "Error"}: ${oneLine(scrub(err?.message || String(err)), 500)}`);
    process.exitCode = 2;
  } finally {
    gatewayAgent.destroy();
  }
}

// Exported for tests; the agent only runs when this file is the entry point.
export {
  makePipeFetch,
  toolHttpRequest,
  toolRunCommand,
  sanitizeAssistantContent,
  connectTarget,
  formatCommandOutput,
  blockedResult,
  isEntryPoint,
};

// import.meta.main only exists from Node 22.18 / 24.2; package.json allows
// >=20, so fall back to comparing the entry script with this module's path
// (realpath for --preserve-symlinks-main, lowercased: Windows paths are
// case-insensitive).
function isEntryPoint() {
  if (typeof import.meta.main === "boolean") return import.meta.main;
  const argv1 = process.argv[1];
  if (!argv1) return false;
  const norm = (p) => {
    const abs = path.resolve(p);
    try {
      return fs.realpathSync.native(abs).toLowerCase();
    } catch {
      return abs.toLowerCase(); // e.g. a parent folder the AppContainer may not stat
    }
  };
  return norm(argv1) === norm(fileURLToPath(import.meta.url));
}

if (isEntryPoint()) await cli();

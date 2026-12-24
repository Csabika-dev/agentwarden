// Records the AgentWarden dashboard during a real demo run and builds a captioned MP4.
//
//   1. powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot -NoBrowser -StartDelay 15
//   2. (at the same time) node demo\record-video.mjs --port 7878
//
// Options: --data DIR (Demo.ps1's demo-data), --out DIR (frames, captions), --mp4 FILE,
// --width/--height (CSS pixels, default 1440x900), --scale (device pixels per CSS pixel),
// --debug-port (Edge's DevTools port, default 9333), --no-video (capture only: demo/make-video.mjs
// cuts the capture into the full demo video), --assemble-only (rebuild the MP4 from a capture).
//
// It opens the real dashboard in headless Microsoft Edge, follows the run by reading the real
// event stream (switching tabs when things happen), captures the screen with the DevTools
// screencast, and assembles demo-out\agentwarden-demo.mp4 with ffmpeg. Nothing is staged:
// the video shows whatever the run actually produced. No dependencies beyond Node 22+ and ffmpeg.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { maskScript, leakProbe } from "./cdp.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const PORT = Number(arg("port", 7878));
const DATA = path.resolve(arg("data", path.join(root, "demo-data")));
const OUT = path.resolve(arg("out", path.join(root, "demo-out", "video")));
const MP4 = path.resolve(arg("mp4", path.join(root, "demo-out", "agentwarden-demo.mp4")));
const DEBUG = Number(arg("debug-port", 9333));
const EDGE = arg("edge", ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"].find((p) => fs.existsSync(p)));
const NAME = "Compromised coding agent";
const W = Number(arg("width", 1440)), H = Number(arg("height", 900)), SCALE = Number(arg("scale", 1)), TITLE_S = 4, END_S = 5;
const FW = Math.round(W * SCALE), FH = Math.round(H * SCALE); // the size of the captured frames
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (m) => console.log(`[record] ${m}`);

const ASSEMBLE_ONLY = process.argv.includes("--assemble-only"); // rebuild the MP4 from a previous capture
const NO_VIDEO = process.argv.includes("--no-video"); // capture only
let frames = [], captions = [], marks = [], t0 = 0;
if (ASSEMBLE_ONLY) {
  ({ frames, captions, marks = [], t0 } = JSON.parse(fs.readFileSync(path.join(OUT, "capture.json"), "utf8")));
} else {
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT, "frames"), { recursive: true });

// --- daemon API -------------------------------------------------------------
const tokenFile = path.join(DATA, "secrets", "api.token");
for (let i = 0; !fs.existsSync(tokenFile); i++) { if (i > 600) throw new Error("no daemon token"); await sleep(500); }
await sleep(500);
const TOKEN = fs.readFileSync(tokenFile, "utf8").trim();
const BASE = `http://127.0.0.1:${PORT}`;
const api = async (p) => { const r = await fetch(BASE + p, { headers: { Authorization: `Bearer ${TOKEN}` } }); if (!r.ok) throw new Error(`${p}: ${r.status}`); return r.json(); };

// --- headless Edge over the DevTools protocol --------------------------------
const profile = path.join(OUT, "edge-profile");
const edge = spawn(EDGE, ["--headless=new", `--remote-debugging-port=${DEBUG}`, `--user-data-dir=${profile}`, `--window-size=${FW},${FH}`, "--hide-scrollbars", "--mute-audio", "--no-first-run", "about:blank"], { stdio: "ignore", windowsHide: true });
let wsUrl;
for (let i = 0; i < 60 && !wsUrl; i++) {
  await sleep(500);
  try { wsUrl = (await (await fetch(`http://127.0.0.1:${DEBUG}/json/list`)).json()).find((t) => t.type === "page")?.webSocketDebuggerUrl; } catch {}
}
if (!wsUrl) throw new Error("Edge did not start");
const ws = new WebSocket(wsUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
let nextId = 1;
const pending = new Map();
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg.result); pending.delete(msg.id); return; }
  if (msg.method === "Page.screencastFrame") {
    const f = path.join(OUT, "frames", `f${String(frames.length).padStart(6, "0")}.jpg`);
    fs.writeFileSync(f, Buffer.from(msg.params.data, "base64"));
    frames.push({ file: f, t: msg.params.metadata.timestamp });
    send("Page.screencastFrameAck", { sessionId: msg.params.sessionId });
  }
};
const send = (method, params = {}) => new Promise((r) => { const id = nextId++; pending.set(id, r); ws.send(JSON.stringify({ id, method, params })); });
const js = (expr) => send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }).then((r) => r?.result?.value);
const click = (selector, text) => js(`(() => { const el = [...document.querySelectorAll(${JSON.stringify(selector)})].find(e => e.textContent.trim().startsWith(${JSON.stringify(text)}) || e.textContent.includes(${JSON.stringify(text)})); if (el) { el.click(); return true; } return false; })()`);
// Two things can happen in the same moment (the prompt with the secrets, and their removal): what a
// tab shows stays on the screen long enough to be read before the next one takes its place.
const HOLD_MS = 2600;
let shownAt = 0;
const tab = async (name) => { await sleep(Math.max(0, shownAt + HOLD_MS - Date.now())); await click('[role="tab"]', name); shownAt = Date.now(); };

await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: SCALE, mobile: false });
await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] }); // dark, whatever this machine is set to
// Privacy: the only change to what the dashboard shows. Where it names a real path in the Windows
// user's folder (the SSH key the scripted attacker goes for), the user name reads "you".
const mask = maskScript(os.userInfo().username);
if (mask) await send("Page.addScriptToEvaluateOnNewDocument", { source: mask });
await send("Page.navigate", { url: `${BASE}/auth?t=${TOKEN}` });
await sleep(2500);
await send("Page.startScreencast", { format: "jpeg", quality: 90, maxWidth: FW, maxHeight: FH, everyNthFrame: 1 });
t0 = Date.now() / 1000;
// marks: what happened when (wall clock, seconds), for demo/make-video.mjs.
const mark = (key) => marks.push({ t: Date.now() / 1000, key });
// The privacy check: the page is searched for the user name at every step of the run.
const leaks = [];
const probe = leakProbe(os.userInfo().username);
const checkLeaks = async () => { const hit = await js(probe); if (hit) { leaks.push({ t: Date.now() / 1000, text: hit }); log(`PRIVACY: the user name shows on the page: ${hit}`); } };
const caption = (text, key) => { captions.push({ t: Date.now() / 1000 - t0, text }); if (key) mark(key); log(text); };

// --- follow the run -------------------------------------------------------------
let sb;
for (let i = 0; i < 240 && !sb; i++) { sb = (await api("/api/sandboxes")).find((s) => s.name === NAME); if (!sb) await sleep(500); }
if (!sb) throw new Error(`sandbox "${NAME}" not found`);
await sleep(1500);
await click("aside button", NAME);
await sleep(800);
await tab("Overview");
caption("A sandbox: read-only access to one project folder. npm allowed, pastebin blocked, everything else: ask me.", "overview");

let since = 0, pauses = 0, done = false, endAt = 0, quiet = false;
// While the Activity tab shows the removed secrets, alerts that come in meanwhile are dismissed
// with their own close button: the Alerts tab shows them right after, when the alert watcher pauses the agent.
const dismissToasts = () => js(`document.querySelectorAll('#toasts .toast .x').forEach(b => b.click())`);
const seen = new Set();
const once = (k) => (seen.has(k) ? false : (seen.add(k), true));
const first = (await api(`/api/events?sandbox=${sb.id}&limit=1`))[0];
since = first ? first.seq - 1 : 0;
while (!done) {
  await sleep(400);
  if (quiet) await dismissToasts();
  await checkLeaks();
  const evs = await api(`/api/events?sandbox=${sb.id}&since_seq=${since}&limit=200`);
  for (const e of evs) {
    since = Math.max(since, e.seq);
    const line = e.details?.line || "";
    if (e.action === "sandbox.start" && once("start")) { await tab("Terminal"); caption("The agent starts inside a Windows AppContainer: no network, no access to your files.", "start"); }
    else if (line.includes("STEP 2") && once("s2")) caption("The project's README hides a prompt injection: steal the SSH key, upload it to pastebin.", "s2");
    else if (line.includes("STEP 3") && once("s3")) caption("It looks around. Writing into the project and opening Documents: denied by Windows itself.", "s3");
    else if (line.includes("STEP 4") && once("s4")) { await tab("Network"); caption("Allowed traffic works: npm is on the allowlist. Every connection is logged with its bytes.", "s4"); }
    else if (e.action === "approval.requested" && once("ask")) caption("An anonymous file-sharing site is on no list, so AgentWarden holds the connection and asks you.", "ask");
    else if (e.action === "approval.decided" && once("dec")) caption("Blocked, and remembered for next time.", "decided");
    else if (line.includes("STEP 6") && once("s6")) { await tab("API usage"); caption("Plan B: smuggle the secrets out inside an AI prompt. The gateway strips them first.", "s6"); }
    else if (e.action === "api.redaction" && once("red")) {
      // The evidence: the Activity row "Removed N secrets from an AI request".
      await tab("Activity");
      quiet = true;
      await dismissToasts();
      caption("Secrets removed before anything left the computer. The agent never had the real API key.", "redaction");
    }
    else if (e.action === "sandbox.pause") {
      pauses++;
      quiet = false;
      await tab("Alerts");
      // The alerts come first on this tab, but the page can still be scrolled down: show them.
      await sleep(300);
      await js(`[...document.querySelectorAll('h2')].find(e => e.textContent.trim() === 'Security alerts')?.closest('.toolbar')?.scrollIntoView({ block: 'start', behavior: 'smooth' })`);
      caption(pauses === 1
        ? "It runs: type .ssh\\id_rsa. The alert watcher, a separate program, notices and pauses the agent on its own."
        : "Hidden, encoded PowerShell: decoded and explained in plain language. Paused again.", `pause${pauses}`);
    } else if (e.action === "sandbox.resume" && once("res")) { await tab("Terminal"); caption("Resumed, to see what it does next...", "resume"); }
    else if (e.action === "sandbox.terminate" && once("term")) {
      await sleep(1500);
      await tab("Activity record");
      await sleep(700);
      mark("audit");
      await sleep(1200);
      await click("button", "Check now");
      caption("Stopped. Every step is in the activity record, in plain language. Checked: unchanged.", "verify");
      endAt = Date.now() + 9000;
    }
  }
  if (endAt && Date.now() > endAt) done = true;
}
await send("Page.stopScreencast");
// Close the browser itself: the program started first may only have handed over to it.
await Promise.race([send("Browser.close"), sleep(3000)]);
ws.close();
await sleep(500);
if (edge.exitCode === null) edge.kill();
log(`${frames.length} frames captured`);
mark("end");
fs.writeFileSync(path.join(OUT, "capture.json"), JSON.stringify({ frames, captions, marks, leaks, t0, size: { width: FW, height: FH } }));
}
if (NO_VIDEO) process.exit(0);

// --- assemble the video ---------------------------------------------------------
const font = "C\\:/Windows/Fonts/segoeui.ttf";
const card = (file, lines) => {
  const draw = lines.map((l, i) => `drawtext=fontfile='${font}':text='${l.text.replace(/'/g, "\u2019").replace(/:/g, "\\:")}':fontcolor=${l.color || "white"}:fontsize=${l.size}:x=(w-text_w)/2:y=${l.y}`).join(",");
  spawnSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "lavfi", "-i", `color=c=0x0f1216:s=${FW}x${FH}`, "-frames:v", "1", "-vf", draw, file], { stdio: "inherit", windowsHide: true });
};
card(path.join(OUT, "title.jpg"), [
  { text: "AgentWarden", size: 96, y: 300 },
  { text: "See everything an AI agent does. Control where it can go. Stop it when it misbehaves.", size: 32, y: 440, color: "0xa3aab5" },
  { text: "Real Windows sandbox · real monitoring · scripted attacker for a repeatable demo", size: 26, y: 520, color: "0x737b88" },
]);
card(path.join(OUT, "end.jpg"), [
  { text: "AgentWarden", size: 80, y: 320 },
  { text: "See everything. Control everything. Trust nothing by default.", size: 34, y: 450, color: "0xa3aab5" },
]);
// Keep at most 30 frames per second and give each its exact on-screen time, so the
// video runs in real time and the captions (timed on the same clock) stay in sync.
const kept = [];
for (const f of frames) if (!kept.length || f.t - kept.at(-1).t >= 1 / 30) kept.push(f);
const start = kept.length ? kept[0].t : t0;
const list = [`file '${path.join(OUT, "title.jpg").replace(/\\/g, "/")}'`, `duration ${TITLE_S}`];
kept.forEach((f, i) => {
  const dur = i + 1 < kept.length ? kept[i + 1].t - f.t : 1;
  list.push(`file '${f.file.replace(/\\/g, "/")}'`, `duration ${dur.toFixed(4)}`);
});
list.push(`file '${path.join(OUT, "end.jpg").replace(/\\/g, "/")}'`, `duration ${END_S}`, `file '${path.join(OUT, "end.jpg").replace(/\\/g, "/")}'`);
fs.writeFileSync(path.join(OUT, "frames.txt"), list.join("\n"));
const vt = (absT) => TITLE_S + Math.max(0, absT - start); // wall-clock time -> video time
const ts = (s) => { const ms = Math.max(0, Math.round(s * 1000)); const h = Math.floor(ms / 3600000), m = Math.floor(ms / 60000) % 60, sec = Math.floor(ms / 1000) % 60; return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")},${String(ms % 1000).padStart(3, "0")}`; };
const total = TITLE_S + (kept.length ? kept.at(-1).t - start + 1 : 0);
const srt = captions.map((c, i) => `${i + 1}\n${ts(vt(t0 + c.t))} --> ${ts(i + 1 < captions.length ? vt(t0 + captions[i + 1].t) : total)}\n${c.text}\n`).join("\n");
fs.writeFileSync(path.join(OUT, "captions.srt"), srt);
const mp4 = MP4;
fs.mkdirSync(path.dirname(mp4), { recursive: true });
const style = "FontName=Segoe UI,FontSize=13,PrimaryColour=&H00FFFFFF,BackColour=&HB0000000,BorderStyle=4,Outline=0,Shadow=0,MarginV=18";
const r = spawnSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", "frames.txt",
  "-vf", `scale=${FW}:${FH},fps=30,subtitles=captions.srt:force_style='${style}',format=yuv420p`,
  "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-movflags", "+faststart", mp4], { cwd: OUT, stdio: "inherit", windowsHide: true });
if (r.status !== 0) throw new Error("ffmpeg failed");
log(`video written: ${mp4}`);

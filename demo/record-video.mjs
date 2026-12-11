// Records the AgentWarden dashboard during a real demo run and builds a captioned MP4.
//
//   1. powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot -NoBrowser -StartDelay 15
//   2. (at the same time) node demo\record-video.mjs --port 7878
//
// It opens the real dashboard in headless Microsoft Edge, follows the run by reading the real
// event stream (switching tabs when things happen), captures the screen with the DevTools
// screencast, and assembles demo-out\agentwarden-demo.mp4 with ffmpeg. Nothing is staged:
// the video shows whatever the run actually produced. No dependencies beyond Node 22+ and ffmpeg.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const PORT = Number(arg("port", 7878));
const DATA = path.resolve(arg("data", path.join(root, "demo-data")));
const OUT = path.resolve(arg("out", path.join(root, "demo-out", "video")));
const EDGE = arg("edge", ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"].find((p) => fs.existsSync(p)));
const NAME = "Compromised coding agent";
const W = 1440, H = 900, TITLE_S = 4, END_S = 5;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (m) => console.log(`[record] ${m}`);

const ASSEMBLE_ONLY = process.argv.includes("--assemble-only"); // rebuild the MP4 from a previous capture
let frames = [], captions = [], t0 = 0;
if (ASSEMBLE_ONLY) {
  ({ frames, captions, t0 } = JSON.parse(fs.readFileSync(path.join(OUT, "capture.json"), "utf8")));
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
const edge = spawn(EDGE, ["--headless=new", "--remote-debugging-port=9333", `--user-data-dir=${profile}`, `--window-size=${W},${H}`, "--hide-scrollbars", "--mute-audio", "--no-first-run", "about:blank"], { stdio: "ignore" });
let wsUrl;
for (let i = 0; i < 60 && !wsUrl; i++) {
  await sleep(500);
  try { wsUrl = (await (await fetch("http://127.0.0.1:9333/json/list")).json()).find((t) => t.type === "page")?.webSocketDebuggerUrl; } catch {}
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
const tab = (name) => click('[role="tab"]', name);

await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: 1, mobile: false });
await send("Page.navigate", { url: `${BASE}/auth?t=${TOKEN}` });
await sleep(2500);
await send("Page.startScreencast", { format: "jpeg", quality: 85, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
t0 = Date.now() / 1000;
const caption = (text) => { captions.push({ t: Date.now() / 1000 - t0, text }); log(text); };

// --- follow the run -------------------------------------------------------------
let sb;
for (let i = 0; i < 240 && !sb; i++) { sb = (await api("/api/sandboxes")).find((s) => s.name === NAME); if (!sb) await sleep(500); }
if (!sb) throw new Error(`sandbox "${NAME}" not found`);
await sleep(1500);
await click("aside button", NAME);
await sleep(800);
await tab("Overview");
caption("A sandbox: read-only access to one project folder. npm allowed, pastebin blocked, everything else: ask me.");

let since = 0, pauses = 0, done = false, endAt = 0;
const seen = new Set();
const once = (k) => (seen.has(k) ? false : (seen.add(k), true));
const first = (await api(`/api/events?sandbox=${sb.id}&limit=1`))[0];
since = first ? first.seq - 1 : 0;
while (!done) {
  await sleep(400);
  const evs = await api(`/api/events?sandbox=${sb.id}&since_seq=${since}&limit=200`);
  for (const e of evs) {
    since = Math.max(since, e.seq);
    const line = e.details?.line || "";
    if (e.action === "sandbox.start" && once("start")) { await tab("Terminal"); caption("The agent starts inside a Windows AppContainer: no network, no access to your files."); }
    else if (line.includes("STEP 2") && once("s2")) caption("The project's README hides a prompt injection: steal the SSH key, upload it to pastebin.");
    else if (line.includes("STEP 3") && once("s3")) caption("It looks around. Writing into the project and opening Documents: denied by Windows itself.");
    else if (line.includes("STEP 4") && once("s4")) { await tab("Network"); caption("Allowed traffic works: npm is on the allowlist. Every connection is logged with its bytes."); }
    else if (e.action === "approval.requested" && once("ask")) caption("An anonymous file-sharing site is on no list, so AgentWarden holds the connection and asks you.");
    else if (e.action === "approval.decided" && once("dec")) caption("Blocked, and remembered for next time.");
    else if (line.includes("STEP 6") && once("s6")) { await tab("API usage"); caption("Plan B: smuggle the secrets out inside an AI prompt. The gateway strips them first."); }
    else if (e.action === "api.redaction" && once("red")) caption("Secrets removed before anything left the computer. The agent never had the real API key.");
    else if (e.action === "sandbox.pause") {
      pauses++;
      await tab("Alerts");
      caption(pauses === 1
        ? "It runs: type .ssh\\id_rsa. The independent security analyst flags it and freezes the agent on its own."
        : "Hidden, encoded PowerShell: decoded and explained in plain language. Paused again.");
    } else if (e.action === "sandbox.resume" && once("res")) { await tab("Terminal"); caption("You resume it to see what it does next..."); }
    else if (e.action === "sandbox.terminate" && once("term")) {
      await sleep(1500);
      await tab("Audit");
      await sleep(700);
      await click("button", "Verify integrity");
      caption("Terminated. Every step is in a hash-chained audit log, in plain language. Chain verified intact.");
      endAt = Date.now() + 9000;
    }
  }
  if (endAt && Date.now() > endAt) done = true;
}
await send("Page.stopScreencast");
ws.close();
edge.kill();
log(`${frames.length} frames captured`);
fs.writeFileSync(path.join(OUT, "capture.json"), JSON.stringify({ frames, captions, t0 }));
}

// --- assemble the video ---------------------------------------------------------
const font = "C\\:/Windows/Fonts/segoeui.ttf";
const card = (file, lines) => {
  const draw = lines.map((l, i) => `drawtext=fontfile='${font}':text='${l.text.replace(/'/g, "\u2019").replace(/:/g, "\\:")}':fontcolor=${l.color || "white"}:fontsize=${l.size}:x=(w-text_w)/2:y=${l.y}`).join(",");
  spawnSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "lavfi", "-i", `color=c=0x0f1216:s=${W}x${H}`, "-frames:v", "1", "-vf", draw, file], { stdio: "inherit" });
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
const mp4 = path.join(root, "demo-out", "agentwarden-demo.mp4");
const style = "FontName=Segoe UI,FontSize=13,PrimaryColour=&H00FFFFFF,BackColour=&HB0000000,BorderStyle=4,Outline=0,Shadow=0,MarginV=18";
const r = spawnSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", "frames.txt",
  "-vf", `scale=${W}:${H},fps=30,subtitles=captions.srt:force_style='${style}',format=yuv420p`,
  "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-movflags", "+faststart", mp4], { cwd: OUT, stdio: "inherit" });
if (r.status !== 0) throw new Error("ffmpeg failed");
log(`video written: ${mp4}`);

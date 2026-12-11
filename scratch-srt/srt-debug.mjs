import { spawn } from "node:child_process";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url + "/../../packages/live/");
const ffmpeg = process.env.FF || require("ffmpeg-static");
const run = (args, label) => new Promise((res) => {
  const c = spawn(ffmpeg, args, { stdio: ["ignore", "ignore", "pipe"] });
  let e = ""; c.stderr.on("data", (b) => (e += b));
  c.on("close", (code) => res({ label, code, e }));
});
const key = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF";
const push = ["-hide_banner","-nostdin","-loglevel","warning","-re","-f","lavfi","-i","testsrc2=size=640x360:rate=30","-re","-f","lavfi","-i","sine=frequency=440:sample_rate=48000","-t","5","-c:v","libx264","-preset","veryfast","-tune","zerolatency","-g","60","-pix_fmt","yuv420p","-b:v","800k","-c:a","aac","-b:a","96k","-f","mpegts"];
async function variant(name, lq, cq, port) {
  const l = run(["-hide_banner","-loglevel","debug","-f","mpegts","-i",`srt://127.0.0.1:${port}?mode=listener${lq}`,"-f","null","-"], name+"-listener");
  await new Promise((r) => setTimeout(r, 1500));
  const c = await run([...push, `srt://127.0.0.1:${port}?mode=caller${cq}`], name+"-caller");
  const lr = await Promise.race([l, new Promise((r) => setTimeout(() => r({label:name+"-listener", code:"running", e:""}), 8000))]);
  for (const x of [c, lr]) console.log(`==== ${x.label} code=${x.code}\n${x.e.split("\n").filter(l=>!/^\s*$/.test(l)).slice(-40).join("\n")}`);
}
const v = (await run(["-version"], "v")); console.log(v.e);
await variant("plain", "", "", 40001);
await variant("pass", `&passphrase=${key}&pbkeylen=32`, `&passphrase=${key}&pbkeylen=32`, 40002);
// await variant("pass-latency", `&passphrase=${key}&pbkeylen=32&latency=200000`, `&passphrase=${key}&pbkeylen=32`, 40003);
// await variant("pass16", `&passphrase=${key}&pbkeylen=16`, `&passphrase=${key}&pbkeylen=16`, 40004);
process.exit(0);

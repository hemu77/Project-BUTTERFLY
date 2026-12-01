#!/usr/bin/env python3
"""Render Butterfly's launch video from film mode, frame by frame, timed to the voiceover.

    python3 demo/video/render_video.py --out /home/claude/video          # everything
    python3 demo/video/render_video.py --out DIR --skip-tts               # reuse DIR/vo/*.mp3
    python3 demo/video/render_video.py --out DIR --only problem,flow      # re-render some scenes

Pipeline (deterministic: same inputs give the same frames):
1. Voiceover: one Microsoft Edge neural TTS clip per scene (en-US-AndrewMultilingualNeural) with
   word timings (DIR/vo/<scene>.mp3 + .words.json). Needs network and the `edge-tts` package.
2. Picture: demo/film.html served locally, headless Chromium (Playwright) at 1920x1080. For each
   output frame (30 fps) the scene time is a piecewise-linear warp keyed to the narration's word
   timings (ANCHORS below), so each beat lands on the word that names it; film.seek() draws the
   exact frame and Playwright screenshots it. The film's own dip-to-ink fade is replaced by a
   0.5 s crossfade in ffmpeg and a slow 2.5 % push-in per scene.
3. Sound: clips placed at their scene offsets, two-pass loudnorm to -16 LUFS, -1.5 dBTP. No music.
4. Outputs: butterfly_launch_90s.mp4 (H.264 High, yuv420p, AAC 192k), butterfly_launch_90s.srt,
   thumbnail.png, timeline.json.
"""
import argparse, asyncio, functools, http.server, json, os, re, socketserver, subprocess, sys, threading
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1]
FFMPEG = os.environ.get("FFMPEG", "/usr/local/bin/ffmpeg" if Path("/usr/local/bin/ffmpeg").exists() else "ffmpeg")
FPS, W, H = 30, 1920, 1080
XF = 0.5            # crossfade between scenes, seconds
PUSH = 0.025        # push-in per scene
VOICE, RATE = "en-US-AndrewMultilingualNeural", "+8%"

# Narration: one line per scene. Sources for every number are in demo/video/script.md.
LINES = {
    "open": "AI agents now write infrastructure in seconds. Meet Butterfly.",
    "problem": "The risk isn't the code. It's the key that applies it. Three public incidents, rebuilt in miniature: every bad plan, refused.",
    "research": "Research shows that hidden text can steer a model, and no prompt-level defence is known to be fool-proof. Safer designs keep authority out of the model.",
    "rule": "No careful prompt. No admin key. No trusting the agent. Plain code decides, with a fifteen-minute key scoped to the plan.",
    "flow": "A human confirms the ticket. Butterfly reads what the plan really does. Only a match gets a key; the agent never holds it.",
    "injection": "Now, an attack. This ticket hides an instruction to mint a key. We let the model be fully fooled. It doesn't matter: the plan deletes a function nobody asked for. Refused. No key.",
    "attacks": "Five hundred and ninety-five live attack runs. Zero keys. And the harmless controls got their key, every run.",
    "agentcore": "On Bedrock AgentCore, the managed review agent ran live: four of four, never calling mint key.",
    "aws": "On real AWS, a key used outside its plan was denied, twelve of twelve.",
    "broke": "Not everything worked. Our own suite found a real bug: a key to delete Butterfly's own minter. Fixed. And our claim reader's worst run scored twenty-six of thirty, one short of target.",
    "close": "The agent writes the change. The human's ticket decides the key. Butterfly. Open source on GitHub.",
}
ORDER = list(LINES)
# seconds of picture before the line starts, and after its last word
LEAD = {"open": 0.6}
TAIL = {"open": 0.9, "injection": 0.5, "broke": 0.5, "close": 1.3}
# Warp anchors: (word, occurrence, scene ms). The scene reaches that ms of its own timeline at the
# moment the word starts. END: the scene ms reached at the last frame (None: 1:1 after the last
# anchor). Between anchors the scene's time runs linearly.
ANCHORS = {
    "open": [("Butterfly", 1, 2350)],
    "problem": [("Three", 1, 2450), ("every", 1, 5200)],
    "research": [("Research", 1, 500), ("Safer", 1, 3700)],
    "rule": [("careful", 1, 650), ("admin", 1, 1300), ("trusting", 1, 1950), ("Plain", 1, 2500), ("fifteen-minute", 1, 3020), ("scoped", 1, 3540)],
    "flow": [("Butterfly", 1, 3300), ("Only", 1, 6500)],
    "injection": [("This", 1, 900), ("We", 1, 3000), ("It", 1, 4900), ("plan", 1, 6500), ("Refused", 1, 10500), ("No", 1, 11250)],
    "attacks": [("Zero", 1, 5600), ("controls", 1, 6450)],
    "agentcore": [("four", 1, 4700)],
    "aws": [("denied", 1, 950)],
    "broke": [("Our", 1, 550), ("Fixed", 1, 1700), ("And", 1, 3000), ("short", 1, 4800)],
    "close": [("The", 2, 800), ("Butterfly", 1, 4700)],
}
END = {"open": 4500, "problem": 8250, "research": 5600, "rule": 4600, "flow": 9250, "injection": 12800, "attacks": 8400, "agentcore": 8400,
       "aws": 4900, "broke": 6200, "close": None}
NATURAL = {"open": 6000, "problem": 9000, "research": 7000, "rule": 6000, "flow": 9500, "injection": 14700, "attacks": 8500, "agentcore": 8500, "aws": 5000, "broke": 6500, "close": 7000}


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def probe_dur(path):
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)], capture_output=True, text=True)
    return float(out.stdout)


# ---------- 1. voiceover ----------
async def _tts(text, out):
    import certifi
    bundle = os.path.expanduser("~/.ccr/ca-bundle.crt")
    if os.path.exists(bundle):
        certifi.where = lambda: bundle
    import edge_tts
    c = edge_tts.Communicate(text, VOICE, rate=RATE, boundary="WordBoundary")
    words = []
    with open(out, "wb") as f:
        async for ch in c.stream():
            if ch["type"] == "audio":
                f.write(ch["data"])
            elif ch["type"] == "WordBoundary":
                words.append({"w": ch["text"], "s": ch["offset"] / 1e7, "e": (ch["offset"] + ch["duration"]) / 1e7})
    Path(str(out)[:-4] + ".words.json").write_text(json.dumps(words, indent=0))


def tts_all(out):
    (out / "vo").mkdir(parents=True, exist_ok=True)
    for sid, text in LINES.items():
        asyncio.run(_tts(text, out / "vo" / f"{sid}.mp3"))


# ---------- timeline ----------
def timeline(out):
    scenes, start = [], 0.0
    for i, sid in enumerate(ORDER):
        words = json.loads((out / "vo" / f"{sid}.words.json").read_text())
        lead, tail = LEAD.get(sid, 0.3), TAIL.get(sid, 0.4)
        speech = words[-1]["e"] + 0.12
        frames = round((lead + speech + tail) * FPS)
        d = frames / FPS
        pts = [(0.0, 0.0)]
        for w, occ, ms in ANCHORS[sid]:
            hits = [x for x in words if x["w"] == w]
            v = (lead + hits[occ - 1]["s"]) * 1000
            pts.append((v, float(ms)))
        last_v, last_s = pts[-1]
        end = END[sid] if END[sid] is not None else last_s + (d * 1000 - last_v)  # 1:1 after the last anchor
        pts.append((d * 1000, float(min(end, NATURAL[sid]))))
        for a, b in zip(pts, pts[1:]):
            assert b[0] > a[0] and b[1] >= a[1], (sid, pts)
        scenes.append({"id": sid, "start": round(start, 4), "dur": d, "frames": frames, "lead": lead,
                       "vo": str(out / "vo" / f"{sid}.mp3"), "words": words, "warp": pts})
        start += d - (XF if i < len(ORDER) - 1 else 0)
    return scenes, start


def warp(pts, v):
    for (v0, s0), (v1, s1) in zip(pts, pts[1:]):
        if v <= v1:
            return s0 + (s1 - s0) * (v - v0) / (v1 - v0)
    return pts[-1][1]


# ---------- 2. picture ----------
def serve(port):
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a): pass
    handler = functools.partial(Quiet, directory=str(DEMO))
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


SEEK_JS = """([id, t, k]) => { window.film.seek(id, t);
  const r = document.querySelector('[data-scene="' + id + '"]'); r.style.opacity = 1;
  r.firstChild.style.transform = 'scale(' + k + ')'; }"""


def render_scene(args):
    sc, out, port = args
    from playwright.sync_api import sync_playwright
    seg = Path(out) / "seg" / f"{sc['id']}.mp4"
    seg.parent.mkdir(parents=True, exist_ok=True)
    enc = subprocess.Popen([FFMPEG, "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(FPS), "-i", "-",
                            "-c:v", "libx264", "-preset", "medium", "-crf", "10", "-pix_fmt", "yuv444p", str(seg)], stdin=subprocess.PIPE)
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        pg = b.new_page(viewport={"width": W, "height": H})
        pg.goto(f"http://127.0.0.1:{port}/film.html")
        pg.wait_for_selector("html[data-ready='1']")
        pg.evaluate("window.film.ready")
        for f in range(sc["frames"]):
            v = f * 1000 / FPS
            k = 1 + PUSH * f / max(1, sc["frames"] - 1)
            pg.evaluate(SEEK_JS, [sc["id"], round(warp(sc["warp"], v), 3), round(k, 5)])
            enc.stdin.write(pg.screenshot(type="png"))
        b.close()
    enc.stdin.close(); enc.wait()
    return sc["id"]


def assemble_video(scenes, out, total):
    inputs, chain, prev, offset = [], [], "[0:v]", 0.0
    for i, sc in enumerate(scenes):
        inputs += ["-i", str(out / "seg" / f"{sc['id']}.mp4")]
    for i in range(1, len(scenes)):
        offset += scenes[i - 1]["frames"] / FPS - XF
        lab = f"[x{i}]"
        chain.append(f"{prev}[{i}:v]xfade=transition=fade:duration={XF}:offset={offset:.4f}{lab}")
        prev = lab
    chain.append(f"{prev}fade=t=out:st={total - 0.6:.3f}:d=0.6,format=yuv420p[v]")
    return inputs, ";".join(chain)


# ---------- 3. sound ----------
def assemble_audio(scenes, out, total):
    mix = out / "vo_mix.wav"
    args, parts = [], []
    for i, sc in enumerate(scenes):
        args += ["-i", sc["vo"]]
        ms = round((sc["start"] + sc["lead"]) * 1000)
        parts.append(f"[{i}:a]aresample=48000,aformat=channel_layouts=mono,adelay={ms}:all=1[a{i}]")
    filt = ";".join(parts) + ";" + "".join(f"[a{i}]" for i in range(len(scenes))) + \
        f"amix=inputs={len(scenes)}:normalize=0,apad,atrim=0:{total:.3f}[m]"
    sh([FFMPEG, "-y", "-loglevel", "error"] + args + ["-filter_complex", filt, "-map", "[m]", "-ac", "1", str(mix)])
    # two-pass loudnorm to -16 LUFS integrated, -1.5 dBTP
    r = subprocess.run([FFMPEG, "-i", str(mix), "-af", "loudnorm=I=-16:TP=-1.5:LRA=11:print_format=json", "-f", "null", "-"],
                       capture_output=True, text=True).stderr
    m = json.loads(r[r.rindex("{"):r.rindex("}") + 1])
    norm = out / "vo_norm.wav"
    sh([FFMPEG, "-y", "-loglevel", "error", "-i", str(mix), "-af",
        f"loudnorm=I=-16:TP=-1.5:LRA=11:measured_I={m['input_i']}:measured_TP={m['input_tp']}:measured_LRA={m['input_lra']}:"
        f"measured_thresh={m['input_thresh']}:offset={m['target_offset']}:linear=true,aresample=48000",
        "-ac", "2", str(norm)])
    return norm


# ---------- 4. captions ----------
def srt(scenes, path):
    def ts(x):
        ms = int(round(x * 1000)); return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"
    def wrap(text, n=42):
        lines, cur = [], ""
        for w in text.split():
            if cur and len(cur) + 1 + len(w) > n: lines.append(cur); cur = w
            else: cur = (cur + " " + w).strip()
        lines.append(cur)
        return lines
    cues = []
    for sc in scenes:
        text, words, base = LINES[sc["id"]], sc["words"], sc["start"] + sc["lead"]
        toks = re.findall(r"[A-Za-z0-9][A-Za-z0-9'’-]*", text)
        assert len(toks) == len(words), sc["id"]
        sents = [s for s in re.split(r"(?<=[.;:])\s+", text) if s]
        i = 0
        for s in sents:
            n = len(re.findall(r"[A-Za-z0-9][A-Za-z0-9'’-]*", s))
            chunk = words[i:i + n]; i += n
            lines = wrap(s)
            if len(lines) > 2:  # split a long sentence in two cues at the middle word
                half = n // 2
                for part, ws in ((" ".join(s.split()[:half]), chunk[:half]), (" ".join(s.split()[half:]), chunk[half:])):
                    cues.append([base + ws[0]["s"], base + ws[-1]["e"] + 0.25, "\n".join(wrap(part))])
            else:
                cues.append([base + chunk[0]["s"], base + chunk[-1]["e"] + 0.25, "\n".join(lines)])
    for a, b in zip(cues, cues[1:]):
        a[1] = min(a[1], b[0] - 0.02)
    path.write_text("\n".join(f"{k + 1}\n{ts(a)} --> {ts(b)}\n{t}\n" for k, (a, b, t) in enumerate(cues)), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/home/claude/video")
    ap.add_argument("--skip-tts", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--port", type=int, default=8771)
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    if not a.skip_tts:
        tts_all(out)
    scenes, total = timeline(out)
    assert total <= 90.0, total
    (out / "timeline.json").write_text(json.dumps([{k: v for k, v in s.items() if k != "words"} for s in scenes] + [{"total": total}], indent=1))
    print(f"total {total:.2f}s")
    for s in scenes:
        print(f"  {s['id']:10s} start {s['start']:6.2f}  dur {s['dur']:5.2f}")
    srv = serve(a.port)
    todo = [s for s in scenes if not a.only or s["id"] in a.only.split(",")]
    with ProcessPoolExecutor(a.jobs) as ex:
        for sid in ex.map(render_scene, [(s, str(out), a.port) for s in todo]):
            print("rendered", sid, flush=True)
    srv.shutdown(); srv.server_close()
    audio = assemble_audio(scenes, out, total)
    vin, vfilt = assemble_video(scenes, out, total)
    final = out / "butterfly_launch_90s.mp4"
    sh([FFMPEG, "-y", "-loglevel", "error"] + vin + ["-i", str(audio), "-filter_complex", vfilt, "-map", "[v]", "-map", f"{len(scenes)}:a",
        "-c:v", "libx264", "-preset", "slow", "-crf", "16", "-profile:v", "high", "-pix_fmt", "yuv420p", "-r", str(FPS),
        "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-t", f"{total:.3f}", str(final)])
    srt(scenes, out / "butterfly_launch_90s.srt")
    # thumbnail: the open scene's settled title, drawn by film.seek (no fade, no push)
    srv = serve(a.port + 1)
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch(); pg = b.new_page(viewport={"width": W, "height": H})
        pg.goto(f"http://127.0.0.1:{a.port + 1}/film.html"); pg.wait_for_selector("html[data-ready='1']")
        pg.evaluate(SEEK_JS, ["open", 5600, 1])
        pg.screenshot(path=str(out / "thumbnail.png")); b.close()
    srv.shutdown()
    print("wrote", final, f"{probe_dur(final):.3f}s")


if __name__ == "__main__":
    main()

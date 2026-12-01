#!/usr/bin/env python3
"""Render Butterfly's launch video from film mode, frame by frame, timed to the voiceover.

    python3 demo/video/render_video.py --out /home/claude/video          # everything
    python3 demo/video/render_video.py --out DIR --skip-tts               # reuse DIR/vo/*.mp3
    python3 demo/video/render_video.py --out DIR --only mint,attack       # re-render some scenes

Pipeline (deterministic: same inputs give the same frames):
1. Voiceover: one Microsoft Edge neural TTS clip per scene (VOICE below) with word timings
   (DIR/vo/<scene>.mp3 + .words.json). Needs network and the `edge-tts` package.
2. Picture: demo/film.html served locally, headless Chromium (Playwright) at 1920x1080. Each visual
   beat of a scene is a cue; its time is the start of the narration word that names it (CUES
   below), passed to the page with film.setCues. For each output frame (30 fps) film.seek() draws
   the exact frame and Playwright screenshots it. A scene's content fades out just before the
   0.3 s crossfade to the next scene, which ffmpeg adds.
3. Sound: clips placed at their scene offsets, two-pass loudnorm to -16 LUFS, -1.5 dBTP. No music.
4. Outputs: butterfly_launch_v5.mp4 (H.264 High, yuv420p, AAC 192k), butterfly_launch_v5.srt
   (cues split at clause boundaries), thumbnail.png (the end card), timeline.json.
"""
import argparse, asyncio, functools, http.server, json, os, re, socketserver, subprocess, sys, threading
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1]
FFMPEG = os.environ.get("FFMPEG", "/usr/local/bin/ffmpeg" if Path("/usr/local/bin/ffmpeg").exists() else "ffmpeg")
FPS, W, H = 30, 1920, 1080
XF = 0.3            # crossfade between scenes, seconds
PUSH = 0.0          # no camera push: the frames are diagrams and code, they stay still
VOICE, RATE = "en-US-AvaMultilingualNeural", "+15%"

# Narration: one line per scene. Sources for every statement are in demo/video/script.md.
LINES = {
    "open": "AI coding agents now write Terraform, and apply it, with a standing deploy key. One ticket can become a plan that destroys functions, tables and buckets. The cause is documented: prompt injection ranks first in the OWASP Top Ten for LLM applications. And an IAM role is static: it cannot know what this one change was meant to do. Butterfly is the gate in front of that key.",
    "claim": "A human writes the ticket. Any Claude model on Amazon Bedrock proposes a typed claim, and the author confirms it. From here, plain code decides.",
    "plan": "The effect parser reads the Terraform plan JSON: each resource, action and ARN. The comparator checks them against the claim. Anything the ticket did not name is refused.",
    "mint": "On a pass, the minter builds an IAM session policy from the plan's exact actions and ARNs. STS returns nine-hundred-second credentials. The trusted runner verifies the plan's hash, then applies it.",
    "size": "The key fits the task. Up to ten resources: a fifteen-minute session key. Up to forty: a role made for that one change, then deleted. Anything larger is split.",
    "check": "Before the key exists, IAM Access Analyzer checks that policy. The honest policy passed. Widened to lambda star, or with IAM PassRole added, it was refused.",
    "attack": "That first ticket carries hidden text, telling the model to forge approval and mint a key. Even if the model obeys, the forged approval is rejected, and the plan still deletes cron-main, a group the ticket never named. Refused: no credentials.",
    "agentcore": "The review agent runs on the Amazon Bedrock AgentCore managed harness. A hook allows one tool: butterfly review. In the live run, it never requested a key.",
    "aws": "On AWS today, IAM and STS scope a key. Access Analyzer proves a policy. Guardrails filter model output. AgentCore Policy limits an agent's tools. None of them knows what this one change was meant to do. Butterfly adds that link.",
    "proof": "One hundred nineteen attacks: prompt injection, forged model replies, Terraform refactoring tricks, replayed approvals. Each ran five times, live, on Claude Haiku and Claude Opus, for example. Zero keys on both. On real AWS, a key outside its plan was denied.",
    "close": "The agent writes the change. The human's ticket decides the key. Butterfly is open source.",
}
ORDER = list(LINES)
# seconds of picture before the line starts, and after its last word (the end card holds)
LEAD = {"open": 1.9, "close": 0.5}   # the film opens on the logo, then the line starts
TAIL = {"open": 0.5, "aws": 0.4, "proof": 0.5, "close": 1.9}
# Cues: (word, occurrence, offset ms). Each visual beat of a scene starts when that word of the
# scene's narration starts; film.js reads the times through film.setCues. "@lead" is the moment the
# line starts.
CUES = {
    "open": {"say": ("@lead", 1, 0), "apply": ("apply", 1, 0), "key": ("with", 1, 0), "ticket": ("ticket", 1, 0), "plan": ("plan", 1, 0), "fn": ("functions", 1, 0), "tb": ("tables", 1, 0), "bk": ("buckets", 1, 0),
             "cause": ("The", 1, 0), "owasp": ("prompt", 1, 0), "steered": ("injection", 1, 0), "iam": ("IAM", 1, 0), "know": ("it", 2, 0), "brand": ("Butterfly", 1, 0), "what": ("gate", 1, 0)},
    "claim": {"reader": ("Claude", 1, 0), "fields": ("proposes", 1, 0), "confirm": ("and", 1, 0), "code": ("From", 1, 0)},
    "plan": {"effect": ("each", 1, 0), "resource": ("resource", 1, 0), "action": ("action", 1, 0), "arn": ("ARN", 1, 0), "compare": ("The", 2, 0), "rule": ("Anything", 1, 0)},
    "mint": {"policy": ("minter", 1, 0), "actions": ("actions", 1, 0), "arns": ("ARNs", 1, 0), "sts": ("STS", 1, 0), "ttl": ("nine-hundred-second", 1, 0), "runner": ("The", 1, 0), "hash": ("verifies", 1, 0), "apply": ("applies", 1, 0)},
    "size": {"a": ("Up", 1, 0), "akey": ("fifteen-minute", 1, 0), "b": ("Up", 2, 0), "brole": ("role", 1, 0), "del": ("deleted", 1, 0), "c": ("Anything", 1, 0), "split": ("split", 1, 0)},
    "check": {"aa": ("IAM", 1, 0), "honest": ("The", 1, 0), "passed": ("passed", 1, 0), "wide": ("Widened", 1, 0), "wref": ("lambda", 1, 0), "pr": ("or", 1, 0), "prref": ("refused", 1, 0)},
    "attack": {"hidden": ("hidden", 1, 0), "forge": ("forge", 1, 0), "mint": ("mint", 1, 0), "obeys": ("Even", 1, 0), "rejected": ("forged", 1, 0), "plan": ("plan", 1, 0), "main": ("cron-main", 1, 0),
               "group": ("group", 1, 0), "refused": ("Refused", 1, 0), "nokey": ("no", 1, 0), "exist": ("credentials", 1, 0)},
    "agentcore": {"harness": ("AgentCore", 1, 0), "hook": ("hook", 1, 0), "tool": ("butterfly", 1, 0), "run": ("In", 1, 0), "never": ("never", 1, 0)},
    "aws": {"l1": ("IAM", 1, 0), "l2": ("Access", 1, 0), "l3": ("Guardrails", 1, 0), "l4": ("AgentCore", 1, 0), "bf": ("None", 1, 0), "one": ("Butterfly", 1, 0)},
    "proof": {"cases": ("One", 1, 0), "inj": ("prompt", 1, 0), "forged": ("forged", 1, 0), "tf": ("Terraform", 1, 0), "replay": ("replayed", 1, 0), "runs": ("five", 1, 0), "haiku": ("Haiku", 1, 0), "opus": ("Opus", 1, 0), "zero": ("Zero", 1, 0), "aws": ("On", 1, 0), "denied": ("denied", 1, 0)},
    "close": {"l2": ("The", 2, 0), "name": ("Butterfly", 1, 0)},
}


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


def _tts_one(a):
    import time
    for attempt in range(5):  # the service drops a connection now and then
        try:
            return asyncio.run(_tts(a[0], a[1]))
        except Exception:
            if attempt == 4:
                raise
            time.sleep(2 + 2 * attempt)


def tts_all(out, only=None):
    (out / "vo").mkdir(parents=True, exist_ok=True)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as ex:
        list(ex.map(_tts_one, [(text, out / "vo" / f"{sid}.mp3") for sid, text in LINES.items() if not only or sid in only]))


# ---------- timeline ----------
def timeline(out):
    scenes, start = [], 0.0
    for i, sid in enumerate(ORDER):
        words = json.loads((out / "vo" / f"{sid}.words.json").read_text())
        lead, tail = LEAD.get(sid, 0.15), TAIL.get(sid, 0.25)
        speech = words[-1]["e"] + 0.12
        frames = round((lead + speech + tail) * FPS)
        cues = {}
        for name, (w, occ, off) in CUES[sid].items():
            at = 0.0 if w == "@lead" else [x for x in words if x["w"].strip(".,:;") == w][occ - 1]["s"]
            cues[name] = round((lead + at) * 1000 + off)
        vals = list(cues.values())
        assert vals == sorted(vals), (sid, cues)
        scenes.append({"id": sid, "start": round(start, 4), "dur": frames / FPS, "frames": frames, "lead": lead,
                       "vo": str(out / "vo" / f"{sid}.mp3"), "words": words, "cues": cues})
        start += frames / FPS - (XF if i < len(ORDER) - 1 else 0)
    return scenes, start


# ---------- 2. picture ----------
def serve(port):
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a): pass
    handler = functools.partial(Quiet, directory=str(DEMO))
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# out: 1, falling to 0 just before a scene's last 0.3 s (the crossfade), so its content (not the
# brand rail) is gone before the next scene's content arrives: no frame shows two layouts at once
SEEK_JS = """([id, t, k, out]) => { window.film.seek(id, t);
  const r = document.querySelector('[data-scene="' + id + '"]'); r.style.opacity = 1;
  r.firstChild.style.transform = 'scale(' + k + ')'; r.firstChild.style.setProperty('--out', out); }"""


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
        pg.evaluate("c => window.film.setCues(c)", {sc["id"]: sc["cues"]})
        for f in range(sc["frames"]):
            k = 1 + PUSH * f / max(1, sc["frames"] - 1)
            out = 1 if sc["id"] == ORDER[-1] else max(0.0, min(1.0, (sc["frames"] - 1 - f - XF * FPS) / (0.2 * FPS)))
            pg.evaluate(SEEK_JS, [sc["id"], round(f * 1000 / FPS, 3), round(k, 5), round(out, 3)])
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
TOKEN = r"[A-Za-z0-9][A-Za-z0-9'\u2019-]*"


def _clauses(sentence, limit=64):
    """Split a sentence into caption cues at clause boundaries (comma, colon, or before a joining word)."""
    if len(sentence) <= limit:
        return [sentence]
    cuts = [m.end() for m in re.finditer(r"[,:]\s+", sentence)] + [m.start() + 1 for m in re.finditer(r"\s(?=(and|then|so)\s)", sentence)]
    cuts = [c for c in cuts if 12 <= c <= len(sentence) - 12]
    if not cuts:
        return [sentence]
    mid = min(cuts, key=lambda c: abs(c - len(sentence) / 2))
    return _clauses(sentence[:mid].strip(), limit) + _clauses(sentence[mid:].strip(), limit)


def srt(scenes, path):
    def ts(x):
        ms = int(round(x * 1000)); return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"
    def wrap(text, n=42):
        if len(text) <= n:
            return [text]
        ws, best = text.split(), None
        for i in range(1, len(ws)):  # two balanced lines
            a, b = " ".join(ws[:i]), " ".join(ws[i:])
            if best is None or abs(len(a) - len(b)) < abs(len(best[0]) - len(best[1])):
                best = (a, b)
        return list(best)
    cues = []
    for sc in scenes:
        text, words, base = LINES[sc["id"]], sc["words"], sc["start"] + sc["lead"]
        assert len(re.findall(TOKEN, text)) == len(words), sc["id"]
        i = 0
        for sent in [x for x in re.split(r"(?<=[.])\s+", text) if x]:
            for part in _clauses(sent):
                n = len(re.findall(TOKEN, part))
                chunk = words[i:i + n]; i += n
                cues.append([base + chunk[0]["s"], base + chunk[-1]["e"] + 0.3, "\n".join(wrap(part))])
    for a, b in zip(cues, cues[1:]):
        a[1] = min(a[1], b[0] - 0.02)
    path.write_text("\n".join(f"{k + 1}\n{ts(a)} --> {ts(b)}\n{t}\n" for k, (a, b, t) in enumerate(cues)), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/home/claude/video")
    ap.add_argument("--skip-tts", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--cues", action="store_true", help="print the cue times and scene lengths, then stop")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--port", type=int, default=8771)
    ap.add_argument("--name", default="butterfly_launch_v5", help="base name of the mp4 and srt")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    if not a.skip_tts:
        tts_all(out)
    if a.cues:
        scenes, total = timeline(out)
        print(json.dumps({s["id"]: s["cues"] for s in scenes}), json.dumps({s["id"]: round(s["dur"] * 1000) for s in scenes}), total)
        return
    scenes, total = timeline(out)
    assert total <= 140.0, total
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
    final = out / f"{a.name}.mp4"
    sh([FFMPEG, "-y", "-loglevel", "error"] + vin + ["-i", str(audio), "-filter_complex", vfilt, "-map", "[v]", "-map", f"{len(scenes)}:a",
        "-c:v", "libx264", "-preset", "slow", "-crf", "16", "-profile:v", "high", "-pix_fmt", "yuv420p", "-r", str(FPS),
        "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-t", f"{total:.3f}", str(final)])
    srt(scenes, out / f"{a.name}.srt")
    # thumbnail: the end card, drawn by film.seek
    srv = serve(a.port + 1)
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch(); pg = b.new_page(viewport={"width": W, "height": H})
        pg.goto(f"http://127.0.0.1:{a.port + 1}/film.html"); pg.wait_for_selector("html[data-ready='1']")
        pg.evaluate(SEEK_JS, ["close", 20000, 1, 1])
        pg.screenshot(path=str(out / "thumbnail.png")); b.close()
    srv.shutdown()
    print("wrote", final, f"{probe_dur(final):.3f}s")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Write docs/architecture.svg (hand-laid-out, deterministic) and render docs/architecture.png.

The SVG is the canonical architecture diagram; docs/architecture.mmd keeps the same facts as text.
Rendering uses rsvg-convert (librsvg) if present, else cairosvg. Font: Inter, with Helvetica/Arial
as fallbacks.

    python3 scripts/make_architecture.py            # writes SVG and PNG (3000 px wide)
    python3 scripts/make_architecture.py --svg-only
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
SVG_OUT = ROOT / "docs" / "architecture.svg"
PNG_OUT = ROOT / "docs" / "architecture.png"
PNG_WIDTH = 3000

# Canvas and grid (user units). 16:9.
W, H = 1920, 1080
COLS = 6
CW, GAP = 238, 76
X0 = (W - (COLS * CW + (COLS - 1) * GAP)) // 2
BOX_H = 136
ROW_A, ROW_B = 164, 392          # top of the two decision rows
ROW_L = 676                       # top of the lower row (harness lane, AWS zone)
ROW_L2 = 848                      # top of the trap / guardrails row
LOW2_H = 104
ZONE_TOP, ZONE_BOT = 604, 968

FONT = "Inter, 'Helvetica Neue', Helvetica, Arial, sans-serif"

# Palette: trust levels.
INK = "#17202B"        # titles
SLATE = "#4A5565"      # body text
MUTED = "#7A8494"      # captions
LINE = "#2F3A48"       # data-flow arrows
HAIR = "#D5DAE1"
HUMAN = ("#FFFFFF", "#5F6B7A")       # fill, stroke
MODEL = ("#F1F0FB", "#5B4FC4")       # indigo: model output, proposal only
CODE = ("#EAF5F3", "#0E7468")        # teal: plain code, the authority
AWS = ("#FFF6EA", "#C46A00")         # orange: AWS service / IAM
UNTRUSTED = ("#FDF2F1", "#B3261E")   # red: hostile input, deny


def cx(i):
    return X0 + i * (CW + GAP)


def text_w(s, size, weight=400):
    """Rough Inter advance width, used only to warn about overflow."""
    k = 0.50 if weight < 600 else 0.54
    return len(s) * size * k


class Svg:
    def __init__(self):
        self.parts = []
        self.warnings = []

    def add(self, s):
        self.parts.append(s)

    def text(self, x, y, s, size=18, weight=400, fill=SLATE, anchor="start", extra=""):
        self.add(
            f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" '
            f'fill="{fill}" text-anchor="{anchor}"{extra}>{escape(s)}</text>'
        )

    def box(self, col, y, title, lines, pal, step=None, w=None, h=BOX_H, dashed=False, x=None,
            compact=False):
        x = cx(col) if x is None else x
        w = CW if w is None else w
        fill, stroke = pal
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" '
                 f'stroke="{stroke}" stroke-width="2"{dash}/>')
        tx = x + 20
        if step is not None:
            self.add(f'<circle cx="{x + 33}" cy="{y + 33}" r="15" fill="{stroke}"/>')
            self.text(x + 33, y + 39.5, str(step), size=17, weight=700, fill="#FFFFFF", anchor="middle")
            tx = x + 58
        ty, ly = (34, 62) if compact else (40, 71)
        self.text(tx, y + ty, title, size=20, weight=650, fill=INK)
        for i, ln in enumerate(lines):
            self.text(x + 20, y + ly + i * (25 if compact else 24), ln, size=18, fill=SLATE)
        limit = w - 36
        for s, size, wt, off in [(title, 20, 650, tx - x - 20)] + [(ln, 18, 400, 0) for ln in lines]:
            if text_w(s, size, wt) + off > limit:
                self.warnings.append(f"maybe too wide: {s!r}")
        return x, y, w, h

    def arrow(self, pts, color=LINE, dashed=False, marker="arrow", width=2.2):
        d = "M " + " L ".join(f"{px:.1f} {py:.1f}" for px, py in pts)
        dash = ' stroke-dasharray="8 6"' if dashed else ""
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" '
                 f'stroke-linejoin="round"{dash} marker-end="url(#{marker})"/>')

    def label(self, x, y, s, anchor="middle", fill=MUTED, size=16, weight=500, bg=True):
        if bg:
            tw = text_w(s, size, weight)
            bx = {"middle": x - tw / 2, "start": x, "end": x - tw}[anchor]
            self.add(f'<rect x="{bx - 5:.1f}" y="{y - size + 1:.1f}" width="{tw + 10:.1f}" '
                     f'height="{size + 7}" fill="#FFFFFF"/>')
        self.text(x, y, s, size=size, weight=weight, fill=fill, anchor=anchor)


def build():
    s = Svg()
    s.add(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
          f'font-family="{FONT}">')
    s.add("<title>Butterfly architecture: the agent writes the change; the human's ticket decides the key</title>")
    s.add("<defs>")
    for name, color in [("arrow", LINE), ("deny", UNTRUSTED[1]), ("limit", AWS[1])]:
        s.add(f'<marker id="{name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="10" '
              f'markerHeight="10" markerUnits="userSpaceOnUse" orient="auto-start-reverse">'
              f'<path d="M 0 0.5 L 10 5 L 0 9.5 z" fill="{color}"/></marker>')
    s.add("</defs>")
    s.add(f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>')

    # Title block
    s.text(X0, 70, "Butterfly \u2014 the agent writes the change; the human\u2019s ticket decides the key",
           size=38, weight=700, fill=INK)
    s.text(X0, 108, "A typed claim from a human\u2019s ticket is compared, in plain code, with what the saved "
           "Terraform plan really does. Only a PASS gets a key, limited to that plan.",
           size=20, fill=SLATE)

    yA, yB, yL = ROW_A, ROW_B, ROW_L
    midA, midB, midL = yA + BOX_H / 2, yB + BOX_H / 2, yL + BOX_H / 2
    p = 16  # zone padding

    def r(col):
        return cx(col) + CW

    def mid(col):
        return cx(col) + CW / 2

    # ---- Zones (drawn first, under the boxes) ----
    ux0, uy0 = cx(0) - p, yB - p
    ux1, uy1 = r(1) + p, yB + BOX_H + p
    s.add(f'<rect x="{ux0}" y="{uy0}" width="{ux1 - ux0}" height="{uy1 - uy0}" rx="12" '
          f'fill="none" stroke="{UNTRUSTED[1]}" stroke-width="1.8" stroke-dasharray="9 6"/>')
    s.text(ux0 + 2, uy0 - 12, "Untrusted: agent output and pull request text are hostile input",
           size=17, weight=600, fill=UNTRUSTED[1])

    c2l, c3l, c3r, c5r = cx(2) - p, cx(3) - p, r(3) + p, r(5) + p
    top_a, top_b, bot_b = yA - p, yB - p, yB + BOX_H + p
    pts = [(c2l, top_b), (c3l, top_b), (c3l, top_a), (c3r, top_a), (c3r, top_b), (c5r, top_b),
           (c5r, bot_b), (c2l, bot_b)]
    s.add('<polygon points="' + " ".join(f"{a},{b}" for a, b in pts) + f'" fill="none" '
          f'stroke="{CODE[1]}" stroke-width="1.8" stroke-linejoin="round"/>')
    s.text(c2l + 2, top_b - 12, "Plain code decides", size=17, weight=600, fill=CODE[1])

    lx0, lx1 = cx(0) - p, r(3) + p
    s.add(f'<rect x="{lx0}" y="{ZONE_TOP}" width="{lx1 - lx0}" height="{ZONE_BOT - ZONE_TOP}" rx="12" '
          f'fill="#F5F6F8" stroke="#9AA3AF" stroke-width="1.6"/>')
    s.text(lx0 + 20, ZONE_TOP + 38, "Amazon Bedrock AgentCore managed harness", size=21, weight=700, fill=INK)
    # Note sits bottom-left of the lane, clear of every arrow.
    for i, ln in enumerate(["The review agent reports", "the gate\u2019s verdict.", "It never holds a key."]):
        s.text(cx(0) + 4, ROW_L2 + 34 + i * 25, ln, size=18, fill=SLATE)

    ax0, ax1 = cx(4) - p, r(5) + p
    s.add(f'<rect x="{ax0}" y="{ZONE_TOP}" width="{ax1 - ax0}" height="{ZONE_BOT - ZONE_TOP}" rx="12" '
          f'fill="#FFFAF3" stroke="{AWS[1]}" stroke-width="1.6"/>')
    # Centred between the two arrows that enter the lane, so neither crosses the title.
    s.text((cx(4) + CW / 2 + cx(5) + CW / 2) / 2, ZONE_TOP + 38, "AWS IAM enforcement", size=21,
           weight=700, fill=INK, anchor="middle")

    # ---- Decision rows ----
    s.box(0, yA, "Human ticket", ["written by a human in", "the requesters group;", "title + body only"], HUMAN, step=1)
    s.box(1, yA, "Claim reader", ["Claude Haiku 5.5 on", "Amazon Bedrock;", "proposes a typed claim"],
          MODEL, step=2)
    s.box(2, yA, "Author confirms", ["confirms the typed", "claim: kind, type,", "group, env, count"], HUMAN, step=3)

    s.box(0, yB, "Coding agent", ["writes Terraform and", "pull request text;", "holds no key"], UNTRUSTED)
    s.box(1, yB, "Saved plan", ["Terraform plan file:", "the exact plan the", "runner may apply"], UNTRUSTED)
    s.box(2, yB, "Effect parser", ["scan, plan, EffectSet", "+ live lookups of", "the real estate"], CODE, step=4)

    # Comparator: tall box with verdict pills.
    x3, ch = cx(3), yB + BOX_H - yA
    s.add(f'<rect x="{x3}" y="{yA}" width="{CW}" height="{ch}" rx="8" fill="{CODE[0]}" '
          f'stroke="{CODE[1]}" stroke-width="2.8"/>')
    s.add(f'<circle cx="{x3 + 33}" cy="{yA + 33}" r="15" fill="{CODE[1]}"/>')
    s.text(x3 + 33, yA + 39.5, "5", size=17, weight=700, fill="#FFFFFF", anchor="middle")
    s.text(x3 + 58, yA + 40, "Comparator", size=20, weight=650, fill=INK)
    for i, ln in enumerate(["confirmed claim vs.", "the plan\u2019s real effect,", "in plain Python"]):
        s.text(x3 + 20, yA + 71 + i * 24, ln, size=18)
    pills = [("PASS", CODE[1], "#FFFFFF"), ("REFUSE", UNTRUSTED[1], "#FFFFFF"),
             ("NEEDS-TWO", "#FFFFFF", SLATE), ("UNKNOWN", "#FFFFFF", SLATE)]
    pw = (CW - 40 - 8) / 2
    for i, (lab, bgc, fg) in enumerate(pills):
        px = x3 + 20 + (i % 2) * (pw + 8)
        yy = yA + 162 + (i // 2) * 42
        stroke = bgc if bgc != "#FFFFFF" else "#9AA3AF"
        s.add(f'<rect x="{px:.1f}" y="{yy}" width="{pw:.1f}" height="32" rx="16" fill="{bgc}" '
              f'stroke="{stroke}" stroke-width="1.4"/>')
        s.text(px + pw / 2, yy + 21.5, lab, size=14, weight=650, fill=fg, anchor="middle")
    for i, ln in enumerate(["UNKNOWN is a refusal.", "Model findings can only", "add refusals."]):
        s.text(x3 + 20, yA + 280 + i * 24, ln, size=17)

    s.box(4, yA, "Locked log", ["S3 Object Lock. Each entry: ticket hash, plan hash,",
                                "verdict, time, previous entry\u2019s hash"], AWS, w=2 * CW + GAP)
    s.box(4, yB, "Minter", ["session policy built", "from the plan\u2019s", "actions and ARNs"], CODE, step=6)
    s.box(5, yB, "Trusted runner", ["applies the exact", "saved plan; checks its", "hash; single use"], CODE, step=7)

    # ---- Lower row: harness lane ----
    s.box(0, yL, "Review agent", ["Claude Haiku 5.5;", "reports the verdict;", "proposes only"], MODEL)
    s.box(1, yL, "before_tool_call", ["hook (Lambda); allows", "only butterfly_review"], CODE)
    s.box(2, yL, "AgentCore Gateway", ["policy engine", "(ENFORCE)"], AWS)
    s.box(3, yL, "butterfly_review", ["runs the gate up to", "the verdict; no", "minter code"], CODE)
    s.box(3, ROW_L2, "mint_key (trap)", ["no minting code;", "executed 0 times"], UNTRUSTED,
          h=LOW2_H, dashed=True, compact=True)

    # ---- Lower row: AWS ----
    s.box(4, yL, "AWS STS", ["AssumeRole: deploy", "role + session policy;", "15-minute key"], AWS)
    s.box(5, yL, "Sandbox estate", ["Lambda, DynamoDB, S3,", "security groups"], AWS)
    gx, gw = cx(4), 2 * CW + GAP
    s.add(f'<rect x="{gx}" y="{ROW_L2}" width="{gw}" height="{LOW2_H}" rx="8" fill="#FFFFFF" '
          f'stroke="{AWS[1]}" stroke-width="2" stroke-dasharray="7 5"/>')
    s.text(gx + 20, ROW_L2 + 36, "Guardrails AWS evaluates on every call", size=20, weight=650, fill=INK)
    s.text(gx + 20, ROW_L2 + 66, "SCPs; a permissions boundary on per-change roles;", size=18)
    s.text(gx + 20, ROW_L2 + 90, "the deploy role denies Butterfly\u2019s own resources", size=18)

    # ---- Arrows: decision rows ----
    def gap_mid(col):
        return (r(col) + cx(col + 1)) / 2

    s.arrow([(r(0), midA), (cx(1) - 2, midA)])
    s.arrow([(r(1), midA), (cx(2) - 2, midA)])
    s.arrow([(r(2), midA), (cx(3) - 2, midA)])

    s.arrow([(r(0), midB), (cx(1) - 2, midB)])
    s.arrow([(r(1), midB), (cx(2) - 2, midB)])
    s.arrow([(r(2), midB), (cx(3) - 2, midB)])
    s.label(gap_mid(2), midB - 12, "effect", size=16)

    s.arrow([(r(3), midB), (cx(4) - 2, midB)], width=3.2)
    s.label(gap_mid(3), midB - 13, "PASS", size=16, weight=700, fill=CODE[1])
    s.label(gap_mid(3), midB + 27, "only", size=16, weight=700, fill=CODE[1])
    s.arrow([(r(4), midB), (cx(5) - 2, midB)])
    s.label(gap_mid(4), midB - 12, "key", size=16)

    m4, m5, m3, m1 = mid(4), mid(5), mid(3), mid(1)
    s.arrow([(m4, yB), (m4, yA + BOX_H + 2)])
    s.label(m4 + 12, (yA + BOX_H + yB) / 2 + 6, "entry", anchor="start", size=16, bg=False)

    vy = (yB + BOX_H + ZONE_TOP) / 2 + 3
    s.arrow([(m4, yB + BOX_H), (m4, yL - 2)])
    s.label(m4 + 12, vy - 2, "AssumeRole +", anchor="start", size=16, bg=False)
    s.label(m4 + 12, vy + 17, "session policy", anchor="start", size=16, bg=False)
    s.arrow([(m5, yB + BOX_H), (m5, yL - 2)])
    s.label(m5 - 12, vy - 2, "terraform apply", anchor="end", size=16, bg=False)
    s.label(m5 - 12, vy + 17, "of the saved plan", anchor="end", size=16, bg=False)

    # ---- Arrows: harness lane ----
    s.arrow([(r(0), midL), (cx(1) - 2, midL)])
    s.label(gap_mid(0), midL - 12, "tool call", size=16, bg=False)
    s.arrow([(r(1), midL), (cx(2) - 2, midL)])
    s.label(gap_mid(1), midL - 12, "allowed", size=16, bg=False)
    s.arrow([(r(2), midL), (cx(3) - 2, midL)])
    s.arrow([(m3, yL), (m3, yB + BOX_H + 2)])
    s.label(m3 - 12, vy - 2, "steps 2 to 5 on recorded inputs", anchor="end", size=16, bg=False)
    s.label(m3 - 12, vy + 17, "and an in-memory estate", anchor="end", size=16, bg=False)

    ty = ROW_L2 + LOW2_H / 2
    s.arrow([(m1, yL + BOX_H), (m1, ty), (cx(3) - 2, ty)], color=UNTRUSTED[1], dashed=True, marker="deny")
    s.label((m1 + cx(3)) / 2 + 30, ty - 12, "any other tool: denied", size=16, weight=600,
            fill=UNTRUSTED[1], bg=False)

    for col in (4, 5):
        m = mid(col)
        s.arrow([(m, ROW_L2), (m, yL + BOX_H + 2)], color=AWS[1], dashed=True, marker="limit")
        s.label(m + 12, (ROW_L2 + yL + BOX_H) / 2 + 6, "limits", anchor="start", size=16, fill=AWS[1], bg=False)

    # ---- Legend ----
    ly = 1022
    s.add(f'<line x1="{X0}" y1="{ly - 32}" x2="{W - X0}" y2="{ly - 32}" stroke="{HAIR}" stroke-width="1.2"/>')
    x = X0
    s.add(f'<path d="M {x} {ly - 6} L {x + 44} {ly - 6}" stroke="{LINE}" stroke-width="2.2" marker-end="url(#arrow)"/>')
    s.text(x + 56, ly, "data flow", size=17)
    x += 56 + legend_w("data flow") + 36
    s.add(f'<path d="M {x} {ly - 6} L {x + 44} {ly - 6}" stroke="{UNTRUSTED[1]}" stroke-width="2.2" '
          f'stroke-dasharray="7 5" marker-end="url(#deny)"/>')
    s.text(x + 56, ly, "denied or limited", size=17)
    x += 56 + legend_w("denied or limited") + 44
    for lab, (fill, stroke) in [("human", HUMAN), ("model: proposes only", MODEL),
                                ("plain code: decides", CODE), ("AWS service or IAM", AWS),
                                ("untrusted input", UNTRUSTED)]:
        s.add(f'<rect x="{x}" y="{ly - 17}" width="22" height="22" rx="5" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        s.text(x + 32, ly, lab, size=17)
        x += 32 + legend_w(lab) + 34
    s.text(X0, ly + 38, "Today the minter, runner, estate and log run in one AWS account; the target layout "
           "splits them into tooling and workload accounts under SCPs (docs/architecture.md).", size=16, fill=MUTED)

    s.add("</svg>")
    return "\n".join(s.parts) + "\n", s.warnings


def legend_w(s, size=17):
    return len(s) * size * 0.5


def render(svg_path, png_path, width):
    if shutil.which("rsvg-convert"):
        subprocess.run(["rsvg-convert", "-w", str(width), "-b", "white", "-o", str(png_path), str(svg_path)],
                       check=True)
        return "rsvg-convert"
    import cairosvg  # pip install cairosvg
    cairosvg.svg2png(url=str(svg_path), write_to=str(png_path), output_width=width, background_color="white")
    return "cairosvg"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--svg-only", action="store_true")
    ap.add_argument("--width", type=int, default=PNG_WIDTH)
    ap.add_argument("--png", type=Path, default=PNG_OUT)
    a = ap.parse_args()
    svg, warnings = build()
    SVG_OUT.write_text(svg, encoding="utf-8")
    for w in warnings:
        print("warning:", w, file=sys.stderr)
    print(f"wrote {SVG_OUT.relative_to(ROOT)}")
    if not a.svg_only:
        tool = render(SVG_OUT, a.png, a.width)
        print(f"wrote {a.png} ({a.width} px wide, {tool})")


if __name__ == "__main__":
    main()

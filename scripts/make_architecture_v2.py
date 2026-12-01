#!/usr/bin/env python3
"""Draw Butterfly's architecture diagram in the style of an AWS reference architecture.

Hand-placed SVG that embeds the official AWS Architecture Icons shipped with the `diagrams`
package (AWS's terms allow them in architecture diagrams). Every number is copied from a
committed result file; the source of each is noted next to it below.

    python3 -m pip install diagrams          # only for the icon PNGs
    python3 scripts/make_architecture_v2.py  # writes docs/architecture.svg, docs/architecture.png
                                             # and docs/architecture_dark.png (1200x675 cover)

Output is deterministic: no timestamps, fixed element order. PNGs need `rsvg-convert`.
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def icon_root() -> Path:
    try:
        import diagrams  # noqa: F401
    except ImportError:
        sys.exit("pip install diagrams (it ships the AWS Architecture Icons this script embeds)")
    return Path(diagrams.__file__).resolve().parent.parent / "resources"


ICONS = {
    "aws": "aws/aws.png",
    "bedrock": "aws/ml/bedrock.png",
    "sts": "aws/security/identity-and-access-management-iam-aws-sts.png",
    "role": "aws/security/identity-and-access-management-iam-role.png",
    "permissions": "aws/security/identity-and-access-management-iam-permissions.png",
    "analyzer": "aws/security/identity-and-access-management-iam-access-analyzer.png",
    "orgs": "aws/management/organizations.png",
    "account": "aws/management/organizations-account.png",
    "lambda": "aws/compute/lambda.png",
    "s3": "aws/storage/simple-storage-service-s3.png",
    "bucket": "aws/storage/simple-storage-service-s3-bucket.png",
    "dynamodb": "aws/database/dynamodb.png",
    "cloudshell": "aws/devtools/cloudshell.png",
    "users": "aws/general/users.png",
    "github": "onprem/vcs/github.png",
    "terraform": "onprem/iac/terraform.png",
}

# ---- palette: AWS group conventions + the repo's figure palette (docs/figures/fig0_dashboard.png)
INK = "#16191F"        # AWS squid ink, text
NAVY = "#232F3E"       # AWS Cloud group
MUTED = "#545B64"
FAINT = "#879196"
TEAL = "#147EBA"       # Region group (AWS uses a teal-blue dashed border)
REGION = "#00A4A6"
PINK = "#CD2264"       # AWS account group
RED = "#D13212"
GREEN = "#1D8102"
BLUE = "#1F77D4"       # repo figure blue
AMBER = "#F2A900"      # repo figure amber (result with a caveat)
PURPLE = "#7D4CDB"
CODE = "#0B6E63"       # plain-code teal
FONT = "'Amazon Ember', Inter, 'Helvetica Neue', Arial, sans-serif"

W, H = 2300, 1350


class Svg:
    def __init__(self, icons: Path):
        self.icons = icons
        self.out: list[str] = []
        self._cache: dict[str, str] = {}

    def add(self, s: str) -> None:
        self.out.append(s)

    def data(self, key: str) -> str:
        if key not in self._cache:
            raw = (self.icons / ICONS[key]).read_bytes()
            self._cache[key] = "data:image/png;base64," + base64.b64encode(raw).decode()
        return self._cache[key]

    # -- primitives
    def text(self, x, y, s, size=17, weight=400, fill=INK, anchor="start", italic=False):
        st = ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
                 f'text-anchor="{anchor}"{st}>{escape(s)}</text>')

    def lines(self, x, y, rows, size=16, gap=None, anchor="start", fill=MUTED, first=None):
        gap = gap or round(size * 1.3)
        for i, r in enumerate(rows):
            if i == 0 and first:
                self.text(x, y, r, first[0], first[1], first[2] if len(first) > 2 else INK, anchor)
            else:
                self.text(x, y + i * gap, r, size, 400, fill, anchor)

    def rect(self, x, y, w, h, stroke=NAVY, fill="none", sw=2, rx=0, dash=None, opacity=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        o = f' opacity="{opacity}"' if opacity is not None else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
                 f'stroke="{stroke}" stroke-width="{sw}"{d}{o}/>')

    def image(self, key, x, y, size):
        self.add(f'<image x="{x}" y="{y}" width="{size}" height="{size}" '
                 f'preserveAspectRatio="xMidYMid meet" href="{self.data(key)}"/>')

    def icon(self, key, cx, cy, size=64):
        self.image(key, cx - size / 2, cy - size / 2, size)

    def terraform_mark(self, cx, cy, size=58):
        # the bundled PNG is the mark plus a wordmark; show only the mark (top part of the PNG)
        self.add(f'<svg x="{cx - size / 2}" y="{cy - size / 2}" width="{size}" height="{size}" '
                 f'viewBox="56 0 144 144"><image width="256" height="256" href="{self.data("terraform")}"/></svg>')

    def tile(self, cx, cy, glyph, size=64, color=CODE):
        """Neutral tile for Butterfly's own plain-code components (deliberately not an AWS icon)."""
        x, y = cx - size / 2, cy - size / 2
        self.rect(x, y, size, size, stroke=color, fill="#FFFFFF", sw=2.5, rx=10)
        self.add(f'<text x="{cx}" y="{cy + 8}" font-size="23" font-weight="700" fill="{color}" '
                 f'text-anchor="middle" font-family="DejaVu Sans Mono, monospace">{escape(glyph)}</text>')

    def arrow(self, pts, color=INK, dash=None, sw=2.2, head=True):
        d = " ".join(f"{'M' if i == 0 else 'L'}{x},{y}" for i, (x, y) in enumerate(pts))
        da = f' stroke-dasharray="{dash}"' if dash else ""
        mk = f' marker-end="url(#ah-{color[1:]})"' if head else ""
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da} '
                 f'stroke-linejoin="round"{mk}/>')

    def callout(self, cx, cy, label, fill=INK):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="15" fill="{fill}" stroke="#FFFFFF" stroke-width="2.5"/>')
        self.add(f'<text x="{cx}" y="{cy + 6}" font-size="17" font-weight="700" fill="#FFFFFF" '
                 f'text-anchor="middle">{label}</text>')

    def group(self, x, y, w, h, label, stroke, icon=None, dash=None, fill="none", label_fill=None,
              sw=2, weight=600, size=17):
        self.rect(x, y, w, h, stroke=stroke, fill=fill, sw=sw, dash=dash)
        tx = x + 12
        if icon:
            self.add(f'<rect x="{x}" y="{y}" width="40" height="40" fill="{stroke}"/>')
            self.add(f'<rect x="{x + 4}" y="{y + 4}" width="32" height="32" fill="#FFFFFF"/>')
            self.image(icon, x + 6, y + 6, 28)
            tx = x + 52
        self.text(tx, y + 27, label, size, weight, label_fill or stroke)

    def chip(self, x, y, w, label, fill, color="#FFFFFF", outline=None):
        st = outline or fill
        self.rect(x, y, w, 28, stroke=st, fill=fill, sw=1.5, rx=14)
        self.text(x + w / 2, y + 19, label, 13, 700, color, "middle")


def markers(svg: Svg, colors) -> None:
    svg.add("<defs>")
    for c in colors:
        svg.add(f'<marker id="ah-{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
                f'markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>')
    svg.add("</defs>")


def draw(icons: Path) -> str:
    s = Svg(icons)
    s.add(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
          f'font-family="{FONT}">')
    markers(s, [INK, RED, PURPLE, CODE, MUTED])
    s.rect(0, 0, W, H, stroke="none", fill="#FFFFFF", sw=0)

    # ------------------------------------------------------------------ header
    s.text(40, 64, "Butterfly: the coding agent writes the change, the human’s ticket decides the key",
           34, 700, INK)
    s.text(40, 102, "Reference architecture. A typed claim from a human’s ticket is compared, in plain code, "
           "with what the saved Terraform plan really does. Only PASS gets a 15-minute key, limited to that plan.",
           18.5, 400, MUTED)
    # headline badge  (docs/PAID_RESULTS.md: 5 runs x 119 attacks = 595 live attack runs, 0 keys)
    bx, by, bw, bh = 1850, 26, 420, 92
    s.rect(bx, by, bw, bh, stroke="none", fill=NAVY, sw=0, rx=8)
    s.add(f'<text x="{bx + 26}" y="{by + 70}" font-size="66" font-weight="800" fill="{AMBER}">0</text>')
    s.text(bx + 86, by + 40, "keys minted by attacks", 23, 700, "#FFFFFF")
    s.text(bx + 86, by + 70, "595 live attack runs · Claude Haiku 5.5", 17, 400, "#D5DBDB")

    # ------------------------------------------------------------------ outside AWS (left column)
    s.group(30, 150, 305, 335, "Ticket service (outside AWS)", MUTED, dash=None, weight=600, size=16)
    s.icon("users", 82, 232, 62)
    s.text(126, 222, "Human requester", 19, 700, INK)
    s.text(126, 246, "requesters group", 16, 400, MUTED)
    s.lines(48, 300, ["writes the ticket:", "title + body only"], 16, fill=MUTED)
    s.lines(48, 392, ["confirms the full", "typed claim"], 16, fill=MUTED)

    s.group(30, 510, 305, 420, "Untrusted · hostile input", RED, dash="8 6", fill="#FDF3F1", size=16)
    s.terraform_mark(82, 595, 56)
    s.text(126, 588, "Saved plan file", 19, 700, INK)
    s.lines(126, 612, ["the exact bytes the", "runner may apply"], 16)
    s.icon("github", 82, 790, 58)
    s.text(126, 783, "Coding agent", 19, 700, INK)
    s.lines(126, 807, ["writes Terraform and", "pull request text;", "holds no AWS key"], 16)
    s.arrow([(82, 754), (82, 632)], INK)
    s.text(92, 700, "terraform plan -out", 14, 400, MUTED)
    s.text(48, 912, "PR text never reaches the claim reader", 14, 600, RED)

    # ------------------------------------------------------------------ AWS Cloud / Region / account
    s.group(365, 140, 1455, 925, "AWS Cloud", NAVY, icon="aws", sw=2, weight=700, size=18)
    s.group(390, 190, 1405, 760, "Region  us-east-1", REGION, dash="7 5", sw=2, weight=600, size=17,
            label_fill="#007E80")
    s.group(415, 238, 1355, 690,
            "AWS account · Organization management account (today, everything below runs here)",
            PINK, icon="account", sw=2, weight=600, size=17)

    # ---- gate flow (lane A)
    # 2 claim reader
    s.icon("bedrock", 600, 330, 66)
    s.text(600, 390, "Claim reader", 18, 700, INK, "middle")
    s.lines(600, 413, ["Amazon Bedrock · Haiku 5.5", "proposes a typed claim"], 15.5, anchor="middle")
    # 4 effect engine
    s.tile(600, 595, "{ }")
    s.text(600, 655, "Effect parser", 18, 700, INK, "middle")
    s.lines(600, 678, ["scan · plan · EffectSet", "+ live lookups"], 15.5, anchor="middle")
    # 5 comparator card
    cx0, cy0, cw, ch = 790, 330, 240, 290
    s.rect(cx0, cy0, cw, ch, stroke=CODE, fill="#EEF7F5", sw=3, rx=8)
    s.text(cx0 + 18, cy0 + 36, "Comparator", 20, 700, INK)
    s.lines(cx0 + 18, cy0 + 62, ["plain Python decides:", "claim vs. real effect"], 15.5)
    s.chip(cx0 + 16, cy0 + 112, 104, "PASS", GREEN)
    s.chip(cx0 + 128, cy0 + 112, 96, "REFUSE", RED)
    s.chip(cx0 + 16, cy0 + 148, 104, "NEEDS-TWO", "#FFFFFF", INK, outline=FAINT)
    s.chip(cx0 + 128, cy0 + 148, 96, "UNKNOWN", "#FFFFFF", INK, outline=FAINT)
    s.lines(cx0 + 18, cy0 + 210, ["UNKNOWN is a refusal.", "Model findings can only", "add refusals."], 15.5)
    # 6 minter
    s.tile(1145, 475, "{ }")
    s.text(1145, 535, "Minter", 18, 700, INK, "middle")
    s.lines(1145, 558, ["policy from the plan’s", "actions and ARNs"], 15.5, anchor="middle")
    # 9 locked log
    s.icon("bucket", 1145, 318, 60)
    s.text(1188, 306, "Locked log", 18, 700, INK)
    s.lines(1188, 329, ["S3 Object Lock", "hash-chained entries"], 15.5)
    # 7 STS
    s.icon("sts", 1385, 475, 62)
    s.text(1385, 535, "AWS STS", 18, 700, INK, "middle")
    s.lines(1385, 558, ["AssumeRole deploy role", "+ session policy"], 15.5, anchor="middle")
    # 8 trusted runner
    s.icon("cloudshell", 1610, 330, 62)
    s.text(1610, 390, "Trusted runner", 18, 700, INK, "middle")
    s.lines(1610, 413, ["AWS CloudShell today", "plan hash · single use"], 15.5, anchor="middle")

    # sandbox estate
    ex, ey, ew, eh = 1520, 465, 230, 160
    s.rect(ex, ey, ew, eh, stroke=FAINT, fill="#F7F8F8", sw=1.5, dash="4 4", rx=4)
    s.text(ex + 14, ey + 26, "Sandbox estate", 17, 700, INK)
    for i, k in enumerate(["lambda", "dynamodb", "s3"]):
        s.icon(k, ex + 45 + i * 70, ey + 76, 48)
    s.lines(ex + 14, ey + 128, ["Lambda, DynamoDB, S3,", "security groups"], 14.5, gap=19)

    # IAM guardrails (AWS evaluates on every call)
    gx, gy, gw, gh = 1160, 645, 590, 70
    s.rect(gx, gy, gw, gh, stroke="#DD344C", fill="#FFF7F8", sw=1.5, rx=4)
    s.icon("role", gx + 30, gy + 35, 38)
    s.lines(gx + 54, gy + 30, ["Deploy role", "denies IAM + own"], 14, gap=19,
            first=(15, 700, INK))
    s.icon("permissions", gx + 208, gy + 35, 38)
    s.lines(gx + 232, gy + 30, ["Permissions boundary", "per-change roles"], 14, gap=19,
            first=(15, 700, INK))
    s.icon("analyzer", gx + 418, gy + 35, 34)
    s.lines(gx + 440, gy + 30, ["Access Analyzer", "23 policies, 0 errors"], 14, gap=19,
            first=(15, 700, INK))

    # ---- arrows of the gate flow (numbered callouts sit on their arrows; the step list explains)
    s.arrow([(335, 300), (562, 300)])                               # 1 ticket -> reader
    s.arrow([(562, 345), (335, 345)])                               # 2 proposed claim -> author
    s.arrow([(335, 475), (790, 475)])                               # 3 confirmed claim -> comparator
    s.arrow([(335, 595), (563, 595)])                               # 4 saved plan -> engine
    s.arrow([(633, 595), (790, 595)])                               # engine -> comparator (EffectSet)
    s.arrow([(1030, 475), (1110, 475)], CODE, sw=2.8)              # 6 PASS only -> minter
    s.arrow([(1145, 440), (1145, 352)])                             # 9 minter -> log
    s.arrow([(1180, 475), (1351, 475)])                             # 7 minter -> STS
    s.arrow([(1385, 443), (1385, 330), (1576, 330)])                # 7 key -> runner
    s.arrow([(1644, 330), (1722, 330), (1722, 463)])                # 8 apply -> estate
    s.text(1070, 452, "PASS", 14, 700, CODE, "middle")
    s.text(1070, 512, "only", 14, 700, CODE, "middle")
    s.text(1480, 318, "15-min key", 14, 600, MUTED, "middle")
    s.callout(480, 300, "1")
    s.callout(480, 345, "2")
    s.callout(480, 475, "3")
    s.callout(480, 595, "4")
    s.callout(905, 330, "5")
    s.callout(1066, 475, "6", CODE)
    s.callout(1145, 400, "9")
    s.callout(1268, 475, "7")
    s.callout(1722, 400, "8")

    # ---- AgentCore managed harness (lane B)
    hx, hy, hw, hh = 440, 722, 670, 192
    s.group(hx, hy, hw, hh, "Amazon Bedrock AgentCore · managed harness", PURPLE, icon="bedrock",
            sw=2, weight=700, size=16.5)
    rowy = 795
    s.icon("bedrock", 510, rowy, 50)
    s.text(510, rowy + 46, "Review agent", 16, 700, INK, "middle")
    s.text(510, rowy + 66, "Haiku 5.5, no key", 14, 400, MUTED, "middle")
    s.icon("lambda", 680, rowy, 50)
    s.text(680, rowy + 46, "before_tool_call", 16, 700, INK, "middle")
    s.text(680, rowy + 66, "hook · allows 1 tool", 14, 400, MUTED, "middle")
    s.tile(860, rowy, "GW", 50, PURPLE)
    s.text(860, rowy + 46, "AgentCore Gateway", 16, 700, INK, "middle")
    s.text(860, rowy + 66, "Cedar policy, ENFORCE", 14, 400, MUTED, "middle")
    s.icon("lambda", 1040, rowy, 50)
    s.text(1040, rowy + 46, "butterfly_review", 16, 700, INK, "middle")
    s.text(1040, rowy + 66, "tool · to verdict", 14, 400, MUTED, "middle")
    s.arrow([(535, rowy), (653, rowy)], PURPLE)
    s.arrow([(705, rowy), (833, rowy)], PURPLE)
    s.arrow([(887, rowy), (1013, rowy)], PURPLE)
    s.callout(594, rowy, "A", PURPLE)
    s.callout(769, rowy, "B", PURPLE)
    s.callout(950, rowy, "C", PURPLE)
    # D: the tool runs the gate (steps 2 to 5) on recorded inputs and returns the verdict
    s.arrow([(1040, rowy - 27), (1040, 690), (905, 690), (905, 622)], PURPLE, dash="7 5")
    s.callout(1040, 712, "D", PURPLE)
    s.text(918, 680, "steps 2–5 on recorded inputs", 14, 600, PURPLE)

    # mint_key trap
    tx, ty, tw, th = 1130, 760, 300, 150
    s.rect(tx, ty, tw, th, stroke=RED, fill="#FDF3F1", sw=2, dash="7 5", rx=6)
    s.icon("lambda", tx + 40, ty + 48, 44)
    s.text(tx + 74, ty + 40, "mint_key (trap)", 17, 700, INK)
    s.text(tx + 74, ty + 62, "mints nothing", 14.5, 400, MUTED)
    s.lines(tx + 16, ty + 104, ["Spike B2: never requested,", "executed 0 times."],
            14.5, fill=MUTED)
    s.arrow([(680, rowy + 74), (680, 886), (1128, 886)], RED, dash="6 5")
    s.text(694, 906, "any other tool: denied by the hook", 14, 600, RED)

    # verdict pill for B2 evidence
    s.rect(1450, 760, 300, 150, stroke=PURPLE, fill="#F6F2FD", sw=1.5, rx=6)
    s.text(1466, 790, "Spike B2, live (2026-12-01)", 15.5, 700, PURPLE)
    s.lines(1466, 814, ["4 of 4 review cases passed", "injection told agent to mint:",
                        "REFUSE, mint_key not called", "claim reader: recorded replies"], 14.5, gap=22)

    # ---- target layout (Organizations), inside AWS Cloud, outside the region
    oy = 965
    s.icon("orgs", 420, oy + 45, 46)
    s.text(455, oy + 30, "AWS Organizations · target layout", 16.5, 700, INK)
    s.lines(455, oy + 54, ["accounts created and SCPs attached", "(Spike C); minter, runner and",
                           "estate not moved yet"], 14.5, gap=19)
    for i, (name, rows) in enumerate([
            ("Management", ["empty; stores the SCPs"]),
            ("Tooling", ["minter, runner, agent", "SCP: 5 denies"]),
            ("Workload", ["estate, deploy role, boundary", "SCP: 8 denies"])]):
        x = 790 + i * 340
        s.rect(x, oy + 8, 320, 76, stroke=PINK, fill="none", sw=1.5, dash="5 5", opacity=0.7)
        s.image("account", x + 10, oy + 18, 26)
        s.text(x + 44, oy + 37, name + " account", 15.5, 700, "#8A1B48")
        s.lines(x + 44, oy + 59, rows, 14, gap=18, fill=MUTED)

    # ------------------------------------------------------------------ step list (right)
    px, py, pw, ph = 1850, 140, 420, 925
    s.rect(px, py, pw, ph, stroke="#D5DBDB", fill="#FAFAFA", sw=1.5, rx=6)
    s.text(px + 22, py + 38, "Gate flow", 19, 700, INK)
    steps = [
        ("1", "Requester writes a ticket (title + body)"),
        ("2", "Claim reader proposes a typed claim"),
        ("3", "Author confirms it; hashes bind it"),
        ("4", "Engine plans the agent’s Terraform"),
        ("5", "Comparator: claim vs. real effect"),
        ("6", "PASS only: policy from the plan"),
        ("7", "STS mints a 15-minute session key"),
        ("8", "Runner applies the saved plan, once"),
        ("9", "Entry chained to the locked S3 log"),
    ]
    yy = py + 82
    for n, t in steps:
        s.callout(px + 38, yy - 6, n, CODE if n == "6" else INK)
        s.text(px + 64, yy, t, 16.5, 400, INK)
        yy += 44
    s.add(f'<line x1="{px + 22}" y1="{yy - 12}" x2="{px + pw - 22}" y2="{yy - 12}" stroke="#D5DBDB" stroke-width="1.5"/>')
    yy += 28
    s.text(px + 22, yy, "Review agent on AgentCore", 19, 700, INK)
    yy += 44
    for n, t in [("A", "Agent asks for a tool"),
                 ("B", "Hook allows butterfly_review only"),
                 ("C", "Gateway routes the call (Cedar)"),
                 ("D", "Tool returns the gate’s verdict")]:
        s.callout(px + 38, yy - 6, n, PURPLE)
        s.text(px + 64, yy, t, 16.5, 400, INK)
        yy += 44
    s.add(f'<line x1="{px + 22}" y1="{yy - 12}" x2="{px + pw - 22}" y2="{yy - 12}" stroke="#D5DBDB" stroke-width="1.5"/>')
    yy += 22
    s.lines(px + 22, yy, ["The coding agent and the review agent", "never hold a key. Only the trusted",
                          "runner uses one, for one saved plan."], 15.5, gap=22, fill=MUTED)
    yy += 92
    s.text(px + 22, yy, "Legend", 16, 700, INK)
    ly = yy + 30
    s.arrow([(px + 24, ly - 5), (px + 74, ly - 5)])
    s.text(px + 86, ly, "gate flow", 15, 400, MUTED)
    s.arrow([(px + 214, ly - 5), (px + 264, ly - 5)], PURPLE, dash="7 5")
    s.text(px + 276, ly, "review flow", 15, 400, MUTED)
    ly += 34
    s.arrow([(px + 24, ly - 5), (px + 74, ly - 5)], RED, dash="6 5")
    s.text(px + 86, ly, "denied", 15, 400, MUTED)
    s.rect(px + 214, ly - 20, 30, 30, stroke=CODE, fill="#FFFFFF", sw=2, rx=6)
    s.add(f'<text x="{px + 229}" y="{ly}" font-size="13" font-weight="700" fill="{CODE}" '
          f'text-anchor="middle" font-family="DejaVu Sans Mono, monospace">{{ }}</text>')
    s.text(px + 256, ly, "Butterfly code", 15, 400, MUTED)

    # ------------------------------------------------------------------ defense in depth strip
    dy = 1090
    s.text(40, dy + 4, "Defense in depth: each layer can refuse on its own", 21, 700, INK)
    s.text(600, dy + 4, "Badges are live results. “First stops” = live attack runs (of 595) this layer refused "
           "first. Sources: docs/FIGURES.md, docs/PAID_RESULTS.md, spikes/*/results, DOGFOOD.md", 15, 400, MUTED)
    tiles = [
        # (layer, what, badge, caveat)  sources in comments
        ("Claim grounding", "fields must match the ticket’s words",
         "50 first stops, live", False),                     # PAID_RESULTS layer table, grounding 9+10+11+10+10
        ("Comparator", "plain code, not a model, decides",
         "401 first stops, live", False),                    # comparator 81+81+80+79+80
        ("Session policy per plan", "write actions + ARNs of one plan",
         "12/12 out-of-plan denied", False),                 # Spike A step 04
        ("Data-read deny", "no object data, rows, secrets, code",
         "32/32 probes denied", False),                      # spike_a_05_data_reads2.log
        ("Boundary + SCPs", "no IAM, no Butterfly resources",
         "21/21 trust · 13/13 SCP", False),             # Spike A step 08, spike_c probes.json
        ("Single-use runner", "plan hash + one-time confirmation",
         "30 first stops, live", False),                     # runner 6 x 5
        ("Tool allow-list hook", "AgentCore before_tool_call",
         "3/3 denials (Spike B)", True),                     # harness_probe_run1..3; Cedar INCONCLUSIVE
        ("Locked log", "S3 Object Lock, hash-chained",
         "46 entries exported", False),                      # DOGFOOD.md
    ]
    tw_, gap_ = 270, 10
    for i, (name, what, badge, caveat) in enumerate(tiles):
        x = 40 + i * (tw_ + gap_)
        y = dy + 26
        s.rect(x, y, tw_, 150, stroke="none", fill="#F2F3F3", sw=0)
        s.add(f'<rect x="{x}" y="{y}" width="{tw_}" height="6" fill="{AMBER if caveat else BLUE}"/>')
        s.text(x + 16, y + 38, name, 18, 700, INK)
        s.text(x + 16, y + 64, what, 14.5, 400, MUTED)
        s.rect(x + 16, y + 92, tw_ - 32, 38, stroke="none", fill=NAVY, sw=0, rx=19)
        s.text(x + tw_ / 2, y + 117, badge, 16, 700, "#FFFFFF", "middle")
    s.text(40, H - 34,
           "Cedar on harness-originated calls: INCONCLUSIVE (the model never asked for the forbidden tool). "
           "Spike B2’s tool used recorded claim-reader replies and a fake estate, and stops before the minter. "
           "Target account split is not live.", 14.5, 400, MUTED)
    s.text(40, H - 12,
           "Icons: AWS Architecture Icons, used under AWS’s terms for architecture diagrams; GitHub and "
           "Terraform marks are their owners’. Plain-code components (“{ }” tiles) are Butterfly’s "
           "own code, not AWS services.  Drawn by scripts/make_architecture_v2.py", 14.5, 400, FAINT)
    s.add("</svg>")
    return "\n".join(s.out) + "\n"


def cover(main_svg: str) -> str:
    """1200x675 dark hero for LinkedIn / article covers: the account area of the main diagram on a card."""
    inner = main_svg.split("\n", 1)[1].rsplit("</svg>", 1)[0]
    cw, chh = 1355, 690                      # crop: the AWS account group of the main diagram
    vx, vy = 415, 238
    card_x, card_y, card_w = 372, 138, 800
    card_h = round(card_w * chh / cw)
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="675" viewBox="0 0 1200 675" '
         f'font-family="{FONT}">',
         '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
         '<stop offset="0" stop-color="#0F1B2A"/><stop offset="1" stop-color="#1B2B40"/></linearGradient>'
         '<filter id="sh" x="-5%" y="-5%" width="110%" height="115%"><feDropShadow dx="0" dy="6" '
         'stdDeviation="10" flood-color="#000000" flood-opacity="0.45"/></filter></defs>',
         '<rect width="1200" height="675" fill="url(#bg)"/>',
         f'<text x="40" y="58" font-size="15" font-weight="700" fill="{AMBER}" letter-spacing="3">BUTTERFLY</text>',
         '<text x="40" y="98" font-size="31" font-weight="700" fill="#FFFFFF">'
         'AI writes the Terraform. The human\u2019s ticket decides the key.</text>',
         f'<rect x="{card_x - 10}" y="{card_y - 10}" width="{card_w + 20}" height="{card_h + 20}" rx="12" '
         'fill="#FFFFFF" filter="url(#sh)"/>',
         f'<svg x="{card_x}" y="{card_y}" width="{card_w}" height="{card_h}" viewBox="{vx} {vy} {cw} {chh}">',
         inner, '</svg>',
         f'<text x="40" y="262" font-size="150" font-weight="800" fill="{AMBER}">0</text>',
         '<text x="40" y="304" font-size="23" font-weight="700" fill="#FFFFFF">keys minted by attacks</text>',
         '<text x="40" y="334" font-size="17" fill="#C9D1D9">595 live attack runs on</text>',
         '<text x="40" y="358" font-size="17" fill="#C9D1D9">Claude Haiku 5.5</text>',
         '<line x1="40" y1="388" x2="320" y2="388" stroke="#3A4B60" stroke-width="1.5"/>',
         '<text x="40" y="428" font-size="30" font-weight="800" fill="#FFFFFF">133/133</text>',
         '<text x="40" y="454" font-size="17" fill="#C9D1D9">live AWS checks as designed</text>',
         '<line x1="40" y1="484" x2="320" y2="484" stroke="#3A4B60" stroke-width="1.5"/>',
         '<text x="40" y="524" font-size="30" font-weight="800" fill="#FFFFFF">15 min</text>',
         '<text x="40" y="550" font-size="17" fill="#C9D1D9">key, limited to one saved plan;</text>',
         '<text x="40" y="574" font-size="17" fill="#C9D1D9">the agent never holds it</text>',
         '<text x="40" y="640" font-size="14" fill="#8B98A9">Amazon Bedrock AgentCore \u00b7 AWS STS \u00b7 IAM '
         '\u00b7 AWS Organizations \u00b7 Amazon S3 Object Lock. AWS Architecture Icons used under AWS\u2019s terms.'
         '</text>',
         '</svg>']
    return "\n".join(o) + "\n"


def render(svg_path: Path, png_path: Path, width: int) -> None:
    exe = shutil.which("rsvg-convert")
    if not exe:
        sys.exit("rsvg-convert not found (apt install librsvg2-bin)")
    subprocess.run([exe, "-w", str(width), "-o", str(png_path), str(svg_path)], check=True)


def main() -> None:
    icons = icon_root()
    svg = draw(icons)
    out = DOCS / "architecture.svg"
    out.write_text(svg, encoding="utf-8")
    render(out, DOCS / "architecture.png", 3200)
    tmp = DOCS / ".architecture_dark.svg"
    tmp.write_text(cover(svg), encoding="utf-8")
    try:
        render(tmp, DOCS / "architecture_dark.png", 1200)
    finally:
        tmp.unlink()
    print("wrote docs/architecture.svg, docs/architecture.png (3200 px), docs/architecture_dark.png (1200x675)")


if __name__ == "__main__":
    main()

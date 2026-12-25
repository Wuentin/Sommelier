"""Sommelier: Certificate Transparency enumeration TUI (crt.sh database and website).

Usage: sommelier [--dir RECON_FOLDER]
Needs: psql (database source) and curl (web source).
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import math
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import tldextract
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.reactive import reactive
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widget import Widget
from textual.widgets import DataTable, Footer, Input, Label, OptionList, RichLog, Static

HOST_RE = re.compile(r"([a-z0-9_][a-z0-9_-]*\.)+[a-z][a-z0-9-]+")
DATE_RE = re.compile(r"\d{4}-\d\d-\d\d")
MAX_OUTPUT = 500 * 1024 * 1024  # bytes accepted from one query
MAX_ROWS = 5000  # rows drawn in the table, to keep it fluid
RETRY_DELAY = 10  # seconds between two attempts

# Bundled public suffix list only: never downloads anything. Private suffixes make
# example.azurewebsites.net a root of its own, instead of all of azurewebsites.net.
_extract = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

PSQL = ["psql", "-X", "-q", "-t", "-A", "-w", "-F", "\t", "-v", "ON_ERROR_STOP=1",
        "-h", "crt.sh", "-p", "5432", "-U", "guest"]
SQL_DATED = """
SELECT ci.NAME_TYPE, ci.NAME_VALUE, max(x509_notAfter(ci.CERTIFICATE))
FROM certificate_and_identities ci
WHERE plainto_tsquery('certwatch', :'term') @@ identities(ci.CERTIFICATE)
GROUP BY ci.NAME_TYPE, ci.NAME_VALUE;
"""
# Fallback without expiry dates, if the server lacks x509_notAfter().
SQL_BASIC = """
SELECT DISTINCT ci.NAME_TYPE, ci.NAME_VALUE, ''
FROM certificate_and_identities ci
WHERE plainto_tsquery('certwatch', :'term') @@ identities(ci.CERTIFICATE);
"""
ORG_NAME_TYPE = "2.5.4.10"
# Serial number, country, locality, state, street, business category, postal code.
NOT_HOST_TYPES = {f"2.5.4.{n}" for n in (5, 6, 7, 8, 9, 15, 17)}


class QueryError(Exception):
    def __init__(self, message: str, retry: bool = True):
        super().__init__(message)
        self.retry = retry


@dataclass
class Host:
    name: str
    root: str
    expires: str = ""  # latest certificate expiry, ISO date, "" if unknown
    sources: set[str] = field(default_factory=set)


@dataclass
class Settings:
    timeout: int
    attempts: int
    light: bool


def clean_host(value: str) -> str | None:
    """Return a lowercase hostname, or None if the value is not one.

    Wildcards are reduced to the fixed part that follows them."""
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value.strip().lower())
    value = re.sub(r"(:\d+)?(/.*)?$", "", value).rstrip(".")
    if "*" in value:
        value = value.rpartition("*")[2].partition(".")[2]
    if not value.isascii():
        try:
            value = value.encode("idna").decode()
        except UnicodeError:
            return None
    return value if HOST_RE.fullmatch(value) else None


def root_of(host: str) -> str:
    return _extract(host).top_domain_under_public_suffix or host


def printable(text: str) -> str:
    """Certificates are untrusted: drop control characters and escape sequences."""
    return "".join(c for c in " ".join(text.split()) if c.isprintable())


def one_line(text: str, limit: int = 160) -> str:
    return printable(text[:limit * 4])[:limit]


def clean_date(value: object) -> str:
    match = DATE_RE.match(str(value or ""))
    return match.group() if match else ""


async def read_limited(stream: asyncio.StreamReader) -> bytes:
    data = bytearray()
    while chunk := await stream.read(1 << 16):
        data += chunk
        if len(data) > MAX_OUTPUT:
            raise QueryError(f"answer larger than {MAX_OUTPUT >> 20} MB", retry=False)
    return bytes(data)


async def run_command(cmd: list[str], stdin: str, timeout: int) -> tuple[int, str, str]:
    """Run a command, and kill it on timeout or cancellation."""
    # The user's own PostgreSQL settings and passwords must never reach crt.sh.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env |= {"PGCONNECT_TIMEOUT": "15", "PGPASSFILE": "/dev/null/none"}
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, env=env, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except FileNotFoundError:
        raise QueryError(f"{cmd[0]} is not installed or not in PATH", retry=False) from None
    except (OSError, ValueError) as exc:
        raise QueryError(f"cannot run {cmd[0]}: {exc}", retry=False) from None

    async def feed() -> None:
        try:
            proc.stdin.write(stdin.encode())
            await proc.stdin.drain()
            proc.stdin.close()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the exit code tells the story

    try:
        _, out, err, _ = await asyncio.wait_for(
            asyncio.gather(feed(), read_limited(proc.stdout), read_limited(proc.stderr),
                           proc.wait()), timeout)
    except TimeoutError:
        raise QueryError(f"timed out after {timeout}s") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")


async def with_retries(label: str, attempts: int, log, call):
    for n in range(1, attempts + 1):
        try:
            return await call()
        except QueryError as exc:
            log(f"{label}: {exc} (attempt {n}/{attempts})", AMBER)
            if not exc.retry or n == attempts:
                raise
            await asyncio.sleep(RETRY_DELAY)


Rows = list[tuple[str, str]]  # (name, expiry)


async def query_psql(term: str, cfg: Settings, log) -> tuple[Rows, set[str]]:
    sql = SQL_DATED

    async def call() -> str:
        nonlocal sql
        cmd = [*PSQL, "-v", f"term={term}", "-f", "-", "certwatch"]
        code, out, err = await run_command(cmd, sql, cfg.timeout)
        if code and sql is SQL_DATED and "x509_notafter" in err.lower():
            log("psql: expiry dates not available, retrying without them", AMBER)
            sql = SQL_BASIC
            code, out, err = await run_command(cmd, sql, cfg.timeout)
        if code:
            raise QueryError(one_line(err) or f"psql exited with code {code}")
        return out

    out = await with_retries(f"psql '{term}'", cfg.attempts, log, call)
    rows: Rows = []
    orgs: set[str] = set()
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        kind, value, expires = parts
        if kind == ORG_NAME_TYPE:
            orgs.add(printable(value))
        elif kind not in NOT_HOST_TYPES:
            rows.append((value, clean_date(expires)))
    return rows, orgs - {""}


async def query_web(query: str, cfg: Settings, log) -> Rows:
    async def call() -> list:
        cmd = ["curl", "-q", "-sS", "-G", "https://crt.sh/", "--data-urlencode", f"q={query}",
               "--data", "output=json", "-w", "\n%{http_code}"]
        if cfg.light:
            cmd += ["--data", "exclude=expired"]
        code, out, err = await run_command(cmd, "", cfg.timeout)
        if code:
            raise QueryError(one_line(err) or f"curl exited with code {code}")
        body, _, status = out.rpartition("\n")
        if status != "200":
            raise QueryError(f"HTTP {status}: {one_line(body, 80)}")
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise QueryError(f"HTTP 200 but invalid JSON: {one_line(body, 80)}") from None
        if not isinstance(data, list) or not all(isinstance(c, dict) for c in data):
            raise QueryError("unexpected JSON answer")
        return data

    rows: Rows = []
    for cert in await with_retries(f"web '{query}'", cfg.attempts, log, call):
        expires = clean_date(cert.get("not_after"))
        names = f"{cert.get('common_name') or ''}\n{cert.get('name_value') or ''}"
        rows += [(name, expires) for name in names.splitlines()]
    return rows


def web_queries(kind: str, term: str) -> list[str]:
    return {"org": [term], "domain": [term, f"%.{term}"], "brand": [f"%{term}%"]}[kind]


def read_lines(path: Path) -> list[str]:
    """Raw lines of a hand-edited file: comments and odd bytes are kept as they are."""
    if not path.exists():
        return []
    return path.read_text("utf-8-sig", "surrogateescape").splitlines()


def read_domains(path: Path) -> set[str]:
    return {name for line in read_lines(path) if (name := clean_host(line))}


def write_file(path: Path, text: str) -> None:
    """Replace a file in one go, so that a failed write never truncates it."""
    path = path.resolve()  # keep symbolic links
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(text, "utf-8", "surrogateescape", newline="")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def merge_lines(path: Path, add: set[str], remove: set[str] = frozenset()) -> str:
    """Current content, minus some domains, plus the new ones at the end."""
    kept = [line for line in read_lines(path) if clean_host(line) not in remove]
    new = sorted(add - {clean_host(line) for line in kept})
    return "".join(f"{line}\n" for line in kept + new)


CSV_FIELDS = ["hostname", "root", "verdict", "latest_expiry", "wildcard_until", "sources"]


# ---- pixel art ----

APP_NAME = "SOMMELIER"  # the logo is drawn from this text (A-Z and spaces)

CELLAR, BORDEAUX, WINE, CORK, CREAM = "#170d12", "#3d1424", "#6b2238", "#c9a58f", "#f7ecd8"
ALERT, AMBER, GOLD, VINE, ROSE, TEAR = (
    "#ff4d3d", "#e09f3e", "#f2c14e", "#9cc23c", "#e8788a", "#9fd8f0")

# 5x7 font: one byte per column, lowest bit at the top.
FONT = {
    "A": "7E1111117E", "B": "7F49494936", "C": "3E41414122", "D": "7F4141221C",
    "E": "7F49494941", "F": "7F09090901", "G": "3E4149497A", "H": "7F0808087F",
    "I": "00417F4100", "J": "2040413F01", "K": "7F08142241", "L": "7F40404040",
    "M": "7F020C027F", "N": "7F0408107F", "O": "3E4141413E", "P": "7F09090906",
    "Q": "3E4151215E", "R": "7F09192946", "S": "4649494931", "T": "01017F0101",
    "U": "3F4040403F", "V": "1F2040201F", "W": "3F4038403F", "X": "6314081463",
    "Y": "0708700807", "Z": "6151494543", " ": "0000",
}
# 3x5 digits: one number per row, highest bit on the left.
DIGITS = ["75557", "26227", "71747", "71717", "55711", "74717", "74757", "71111", "75757", "75717"]
LOGO_ROWS = [GOLD, GOLD, "#eca04e", ROSE, "#dc5470", "#c23a58", "#a82a48"]

GLASS = """
.gggggggggg.
.gwwwwwwwwg.
.gwwwwwwwwg.
.gw12ww12wg.
.gw34ww34wg.
.gwwwwwwwwg.
.gwwwmmwwwg.
..gwwwwwwg..
...gggggg...
.....gg.....
.....gg.....
...gggggg...
""".split()
FLUTE = """
..gggggggg..
..gwwwwwwg..
..gwwwwwwg..
..gwwwwwwg..
..gwwwwwwg..
..gwwwwwwg..
..gwwmmwwg..
...gwwwwg...
....gwwg....
.....gg.....
.....gg.....
...gggggg...
""".split()
# The drink shows the selected source: red, white, or champagne for both. (body, surface)
WINES = {"psql": ("#a3203f", "#d04a66"), "web": ("#dccb62", "#f3eaa6"), "both": ("#eeb04e", "#fff6d5")}
BUBBLE = "#fff6d5"

Pixels = list[list[str | None]]


def draw(pixels: Pixels) -> Text:
    """Render a pixel grid with half blocks: two pixels per character cell."""
    if len(pixels) % 2:
        pixels = [*pixels, [None] * len(pixels[0])]
    text = Text(no_wrap=True)
    for y in range(0, len(pixels), 2):
        if y:
            text.append("\n")
        for top, bottom in zip(pixels[y], pixels[y + 1]):
            if top and bottom:
                text.append("▀", f"{top} on {bottom}")
            elif top or bottom:
                text.append("▀" if top else "▄", top or bottom)
            else:
                text.append(" ")
    return text


def logo_pixels(name: str) -> Pixels:
    columns: list[int] = []
    for char in name.upper():
        columns += [*bytes.fromhex(FONT.get(char, FONT[" "])), 0]
    grid: Pixels = [[None] * len(columns) for _ in range(7)]
    for x, bits in enumerate(columns):
        for y in range(7):
            if bits >> y & 1:
                grid[y][x] = LOGO_ROWS[y]
    return grid


def number_pixels(value: int, color: str) -> Pixels:
    grid: Pixels = [[] for _ in range(5)]
    for char in str(value):
        for y, bits in enumerate(DIGITS[int(char)]):
            grid[y] += [color if int(bits) >> x & 1 else None for x in (2, 1, 0)] + [None]
    return grid


def glass_pixels(mood: str, frame: int, source: str) -> Pixels:
    body, surface = WINES[source]
    level = {"busy": 7 - frame % 7, "error": 5}.get(mood, 2)
    if mood == "busy":  # eyes look left and right
        left = frame // 2 % 2 == 0
        eyes = [CELLAR, CREAM, CELLAR, CREAM] if left else [CREAM, CELLAR, CREAM, CELLAR]
    elif frame % 16 == 0:  # blink
        eyes = ["w", "w", CELLAR, CELLAR]
    else:
        eyes = [CREAM, CELLAR, CELLAR, CELLAR]
    colors = {".": None, "g": CREAM, "m": CELLAR if level <= 6 else CREAM}
    colors |= dict(zip("1234", eyes))
    grid: Pixels = []
    shape = FLUTE if source == "both" else GLASS
    for y, row in enumerate(shape):
        wine = None if y < level else surface if y == level else body
        line = [wine if c == "w" else colors[c] for c in row]
        grid.append([wine if pixel == "w" else pixel for pixel in line])
    if source == "both":  # narrow flute: simple eyes, and bubbles unless it went flat
        if mood != "error":
            for x, phase in ((3, 0), (5, 3), (6, 1), (8, 4)):
                y = 8 - (frame + phase) % 7
                if y > level and shape[y][x] == "w":
                    grid[y][x] = BUBBLE
        look = (-1 if frame // 2 % 2 else 1) if mood == "busy" else 0
        for x in (4 + look, 7 + look):
            for y in (3, 4):
                if y == 4 or mood == "busy" or frame % 16:
                    grid[y][x] = CREAM if y < level else CELLAR
    elif mood == "error":  # sad eyes
        for x in (3, 4, 7, 8):
            grid[3][x] = CREAM if x in (4, 7) else None
            grid[4][x] = CREAM
    if mood == "error":  # half-empty glass: frown, and a falling tear
        grid[6][5] = grid[6][6] = grid[7][4] = grid[7][7] = CELLAR
        x = 7 if source == "both" else 8
        if (drop := frame // 2 % 5) < 3:
            grid[5 + drop][x] = TEAR
    return grid


# Grape varieties: (light berry, shaded berry, edge, shine). Champagne blends both.
BLACK = ("#8a3a78", "#74306a", "#521d4c", "#d79aca")
WHITE = ("#cbc956", "#b3b645", "#87902f", "#f6f3b8")
GRAPES = {"psql": [BLACK], "web": [WHITE], "both": [WHITE, BLACK, WHITE, WHITE, BLACK]}


LEAF = ["..l.l..", "lllllll", ".lldll.", "..ldl..", "...d..."]
SMALL_LEAF = [".l.l.", "lldll", "..d.."]
LEAF_TONES = [(VINE, "#6b8a2a"), ("#7fa632", "#557022"), ("#b3d655", "#7fa632")]
WOOD, DARK_WOOD, TENDRIL = "#9a6844", "#5f3b28", "#6b8a2a"


def blank(width: int, height: int) -> Pixels:
    return [[None] * width for _ in range(height)]


def stamp(grid: Pixels, sprite: Pixels, x: int, y: int) -> None:
    """Paste a sprite, skipping transparent pixels and anything outside the grid."""
    for dy, row in enumerate(sprite):
        for dx, pixel in enumerate(row):
            if pixel and 0 <= y + dy < len(grid) and 0 <= x + dx < len(grid[0]):
                grid[y + dy][x + dx] = pixel


def leaf_pixels(shape: list[str], tone: int) -> Pixels:
    light, dark = LEAF_TONES[tone % len(LEAF_TONES)]
    return [[{"l": light, "d": dark}.get(c) for c in row] for row in shape]


def bunch_pixels(berry: int, rows: list[tuple[int, int]], source: str, glint: int = -1) -> Pixels:
    """Overlapping berries, one of which can glint. Each row is (left offset in half berries, berry count)."""
    varieties = GRAPES[source]
    loose = berry > 3  # big berries are nudged around, so that rows do not look ruled
    width = max(offset + 2 * count for offset, count in rows) * berry // 2
    grid = blank(width, (berry - 1) * len(rows) + 1 + loose)
    berries = 0
    for i, (offset, count) in enumerate(rows):
        for n in range(count):
            berries += 1
            seed = i * 7 + n * 5 + i * n
            light, shade, dark, shine = varieties[seed % len(varieties)]
            if seed % 4 == 1:  # a berry in the shade
                light, shine = shade, light
            if berries - 1 == glint:
                light, shine = shine, "#ffffff"
            sprite = blank(berry, berry)
            for y in range(berry):
                for x in range(berry):
                    if berry > 3 and x in (0, berry - 1) and y in (0, berry - 1):
                        continue  # round corners
                    sprite[y][x] = dark if x == berry - 1 or y == berry - 1 else light
            sprite[1][1] = shine
            if berry > 4:
                sprite[1][2] = sprite[2][1] = shine
            stamp(grid, sprite, n * berry + offset * berry // 2,
                  i * (berry - 1) + (seed % 2 if loose else 0))
    return grid


STEM = 6  # pixels kept above the bunch for the stem and leaves
# Uneven on purpose: shoulders, a bulge on one side, and a tail off center.
SHAPES = [
    [(4, 3), (1, 6), (0, 8), (1, 7), (3, 6), (2, 5), (5, 4), (5, 2), (8, 1)],
    [(4, 4), (0, 7), (1, 7), (2, 6), (5, 4), (4, 3), (7, 1)],
    [(3, 5), (0, 8), (1, 6), (2, 6), (5, 3), (6, 1)],
    [(2, 5), (0, 7), (1, 5), (4, 3), (5, 1)],
    [(2, 3), (0, 5), (1, 4), (4, 1)],
    [(0, 4), (1, 3), (3, 1)],
]
HANGING = [[(0, 3), (1, 2), (1, 1)], [(1, 2), (0, 3), (1, 2), (3, 1)]]
BUNCHES = sorted(((berry, rows) for berry in (3, 4, 5, 6) for rows in SHAPES),
                 key=lambda b: -(b[0] ** 2 * sum(count for _, count in b[1])))


SWAY = [0, 0, 1, 1, 1, 0, 0, -1, -1, -1]  # the breeze, one value per step


def breeze(step: int, delay: int = 0) -> int:
    return SWAY[(step - delay) % len(SWAY)]


def big_bunch(max_width: int, max_rows: int, source: str, step: int) -> Pixels | None:
    """The most imposing bunch that fits, with its bent stem and a leaf."""
    for berry, rows in BUNCHES:
        count = sum(n for _, n in rows)
        bunch = bunch_pixels(berry, rows, source, glint=step // 2 * 7 % count)
        width, height = len(bunch[0]), STEM + len(bunch)
        if width <= max_width and height <= max_rows * 2:
            break
    else:
        return None
    grid = blank(width + 1, height)  # one spare column on the left to swing
    stem = max(width // 2, width - 11) + 1  # right of the text it overlaps
    for y, bend in enumerate((2, 2, 1, 1, 0, 0, 0)):
        stamp(grid, [[WOOD, DARK_WOOD]], stem + bend, y)
    for y, row in enumerate(bunch):  # hangs from the top: only the lower part swings
        stamp(grid, [row], 1 + (breeze(step) if y > len(bunch) * 0.45 else 0), STEM + y)
    stamp(grid, leaf_pixels(LEAF, 0), stem + 4, 1 + (breeze(step, 2) > 0))
    return grid


def branch_height(x: int) -> int:
    """Top of the gnarled branch, in pixels: it wanders between 2 and 5."""
    return 3 + round(1.1 * math.sin(x / 6.5) + 0.7 * math.sin(x / 2.9 + 1))


def pergola(width: int, source: str, crowded: bool, step: int) -> Pixels:
    """A gnarled branch with hanging vines. When crowded, only the right end hangs low."""
    grid = blank(width, 24)
    if not crowded:
        for i, x in enumerate(range(width - 24, -1, -13)):
            top, drop = branch_height(x + 4), 7 + 2 * (i % 2)
            swing = breeze(step, 2 * i + 1)
            for y in range(top, drop):
                stamp(grid, [[TENDRIL]], x + 4 + (swing if y > drop - 2 else 0), y)
            stamp(grid, bunch_pixels(3, HANGING[i % 2], source), x + swing, drop)
    for x in range(width):
        top = branch_height(x)
        thick = 3 if x % 17 in (5, 6, 7) else 2  # knots
        for y in range(thick):
            grid[top + y][x] = DARK_WOOD if y == thick - 1 else WOOD
    for i, x in enumerate(range(width - 7, -5, -6)):
        y = branch_height(max(0, min(width - 1, x + 3))) + (1, 2, -1)[i % 3]
        shape = SMALL_LEAF if i % 2 else LEAF
        stamp(grid, leaf_pixels(shape, i), x + (breeze(step, i) if i % 2 else 0), y)
    if crowded:  # keep the counters readable
        for y in range(8, len(grid)):
            grid[y] = [None] * width
    # The right end cascades over the frame below.
    for y in range(4, 24):
        stamp(grid, [[TENDRIL]], width - 1 - ((y + step // 3) // 3) % 2, y)
    if width >= 11:
        swing = min(0, breeze(step, 3))
        stamp(grid, bunch_pixels(3, HANGING[1], source), width - 10 + swing, 8)
        stamp(grid, leaf_pixels(LEAF, 2), width - 8, 5)
    for y, tone in ((18, 1), (21, 0)):
        stamp(grid, [[LEAF_TONES[tone][0]] * 2], width - 2, y)
    # A ladybug strolls along the branch and back.
    path = max(1, width - 6)
    walk = step // 2 % (2 * path)
    x = walk if walk < path else 2 * path - walk
    bug = [[None, ALERT, ALERT, None], [None, ALERT, ALERT, "#4a2a30"]]
    if walk >= path:
        bug = [row[::-1] for row in bug]
    stamp(grid, bug, x, branch_height(x + 1) - 2)
    return grid


class Decor(Static):
    """One run of non-empty cells, drawn above the interface.

    Terminal widgets are opaque rectangles, so each picture is cut into runs:
    whatever is around the grapes and leaves stays visible."""

    run: Run | None = None

    def show_run(self, run: Run) -> None:
        old, self.run = self.run, run
        self.display = True
        if old == run:
            return
        x, y, top, bottom = run
        if old is None or old[:2] != run[:2]:
            self.styles.offset = (x, y)
        if old is None or len(old[2]) != len(top):
            self.styles.width = len(top)
        self.update(draw([list(top), list(bottom)]), layout=False)


Run = tuple[int, int, tuple, tuple]  # x, y, upper pixels, lower pixels


def decor_runs(name: str, pixels: Pixels, x: int, y: int) -> dict[tuple[str, int, int], Run]:
    pixels = pixels + [[None] * len(pixels[0])] * (len(pixels) % 2)
    runs = {}
    for row in range(0, len(pixels), 2):
        top, bottom = pixels[row], pixels[row + 1]
        start = None
        found = 0
        for col in range(len(top) + 1):
            filled = col < len(top) and (top[col] or bottom[col])
            if filled and start is None:
                start = col
            elif not filled and start is not None:
                runs[name, row, found] = (x + start, y + row // 2,
                                          tuple(top[start:col]), tuple(bottom[start:col]))
                found += 1
                start = None
    return runs


class Mascot(Static):
    """The glass: blinks when idle, fills up when busy, cries half-empty on failure."""


class Counter(Static):
    def __init__(self, label: str, color: str, **kwargs):
        super().__init__(**kwargs)
        self.label, self.color = label, color

    def show(self, value: int) -> None:
        text = draw(number_pixels(value, self.color))
        text.append(f"\n{self.label}", CORK)
        self.update(text)


class Choice(Widget, can_focus=True):
    """One-line segmented control."""

    BINDINGS = [Binding("left", "move(-1)", show=False), Binding("right,space", "move(1)", show=False)]
    value: reactive[str] = reactive("")

    def __init__(self, options: list[tuple[str, str]], **kwargs):
        super().__init__(**kwargs)
        self.options = options
        self.set_reactive(Choice.value, options[0][1])

    def render(self) -> Text:
        text = Text(no_wrap=True)
        for label, value in self.options:
            active = f"bold {CELLAR} on {GOLD if self.has_focus else ROSE}"
            text.append(f" {label} ", active if value == self.value else f"{CORK} on {BORDEAUX}")
        return text

    def action_move(self, step: int) -> None:
        values = [value for _, value in self.options]
        self.value = values[(values.index(self.value) + step) % len(values)]

    def on_click(self, event) -> None:
        end = 0
        for label, value in self.options:
            end += len(label) + 2
            if event.x < end:
                self.value = value
                return


class Toggle(Widget, can_focus=True):
    BINDINGS = [Binding("space,enter", "flip", show=False)]
    value: reactive[bool] = reactive(False)

    class Changed(Message):
        def __init__(self, toggle: Toggle):
            super().__init__()
            self.toggle = toggle

        @property
        def control(self) -> Toggle:
            return self.toggle

    def __init__(self, label: str, value: bool = False, **kwargs):
        super().__init__(**kwargs)
        self.label = label
        self.set_reactive(Toggle.value, value)

    def render(self) -> Text:
        text = Text(no_wrap=True)
        text.append(" ON  " if self.value else " OFF ",
                    f"bold {CELLAR} on {VINE}" if self.value else f"{CORK} on {WINE}")
        text.append(f" {self.label}", GOLD if self.has_focus else CREAM)
        return text

    def watch_value(self) -> None:
        self.post_message(self.Changed(self))

    def action_flip(self) -> None:
        self.value = not self.value

    def on_click(self) -> None:
        self.action_flip()


BADGES = {"accepted": (" AOC  ", f"bold {CELLAR} on {VINE}"),
          "rejected": (" SPIT ", f"bold {CELLAR} on {ALERT}"),
          "pending": ("  ??  ", f"bold {CELLAR} on {AMBER}")}
CELLAR_THEME = Theme(
    name="cellar", dark=True, primary=ROSE, secondary=AMBER, accent=GOLD, foreground=CREAM,
    background=CELLAR, surface=CELLAR, panel=BORDEAUX, success=VINE, warning=AMBER, error=ALERT)


class OrgPicker(ModalScreen[str | None]):
    """List of the organization names seen in certificates."""

    CSS = f"""
    OrgPicker {{ align: center middle; background: {CELLAR} 60%; }}
    OrgPicker OptionList {{ width: 64; max-width: 90%; height: auto; max-height: 70%;
        background: {CELLAR}; color: {CREAM}; border: outer {ROSE}; padding: 0 1;
        border-title-color: {CELLAR}; border-title-background: {ROSE}; border-title-style: bold;
        border-subtitle-color: {CELLAR}; border-subtitle-background: {ROSE}; }}
    OrgPicker OptionList > .option-list--option-highlighted {{
        background: {WINE}; color: {GOLD}; text-style: bold; }}
    """
    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("c", "copy", "Copy"),
                Binding("C", "copy_all", "Copy all")]

    def __init__(self, names: list[str]):
        super().__init__()
        self.names = names

    def compose(self) -> ComposeResult:
        picker = OptionList(*(Text(name) for name in self.names))
        picker.border_title = " LABELS: ORGANIZATIONS "
        picker.border_subtitle = " Enter use  c copy  C copy all  Esc close "
        yield picker

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self.names[event.option_index])

    def action_copy(self) -> None:
        index = self.query_one(OptionList).highlighted
        if index is not None:
            self.app.copy(self.names[index])
            self.dismiss(None)

    def action_copy_all(self) -> None:
        self.app.copy("\n".join(self.names))
        self.dismiss(None)


class Sommelier(App):
    TITLE = "Sommelier"
    ENABLE_COMMAND_PALETTE = False
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (120, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (30, "-tall"), (50, "-roomy")]
    CSS = f"""
    Screen {{ background: {CELLAR}; layers: default decor; }}
    #banner {{ height: 8; padding: 1 11 0 2; }}
    #mascot {{ width: 15; }}
    #title {{ width: 1fr; }}
    Counter {{ width: auto; min-width: 9; margin: 3 0 0 2; }}
    .-narrow Counter {{ display: none; }}
    .-short #banner {{ display: none; }}
    #side {{ width: 38; }}
    .-narrow #side {{ width: 36; }}
    .panel {{ border: outer {BORDEAUX}; border-title-color: {GOLD}; border-title-background: {BORDEAUX};
        border-title-style: bold; border-subtitle-color: {CORK};
        border-subtitle-background: {BORDEAUX}; height: auto; padding: 0 1; }}
    .panel:focus-within, .panel:focus {{ border: outer {ROSE};
        border-title-color: {CELLAR}; border-title-background: {ROSE};
        border-subtitle-color: {CELLAR}; border-subtitle-background: {ROSE}; }}
    .-roomy #side .panel {{ padding: 1 1; }}
    #grapes {{ height: 1fr; }}
    Decor {{ layer: decor; position: absolute; height: 1; background: {CELLAR}; }}
    .field {{ height: 1; }}
    .field Label {{ width: 10; color: {CORK}; }}
    .field Input {{ width: 1fr; background: {BORDEAUX}; color: {CREAM}; }}
    .field Input.number {{ width: 8; }}
    .field Input:focus {{ background: {WINE}; }}
    Choice {{ height: 1; width: 1fr; }}
    Toggle {{ height: 1; }}
    #light {{ width: 25; }}
    #table {{ height: 1fr; background: {CELLAR}; background-tint: {CELLAR} 0%; scrollbar-size-vertical: 1; }}
    #table > .datatable--header {{ background: {CELLAR}; color: {AMBER}; text-style: bold; }}
    #table > .datatable--odd-row {{ background: {CELLAR}; }}
    #table > .datatable--even-row {{ background: #21131a; }}
    #table > .datatable--cursor {{ background: {WINE}; color: {GOLD}; text-style: bold; }}
    #log {{ height: 8; background: {CELLAR}; scrollbar-size-vertical: 1; }}
    Footer {{ background: {BORDEAUX}; }}
    FooterKey .footer-key--key {{ background: {GOLD}; color: {CELLAR}; text-style: bold; }}
    FooterKey .footer-key--description {{ padding: 0 1; background: {BORDEAUX}; color: {CREAM}; }}
    .-narrow FooterKey .footer-key--description {{ padding: 0 1 0 0; }}
    """
    BINDINGS = [
        Binding("ctrl+r", "run", "Run", show=False),
        Binding("ctrl+t", "next_choice('#kind')", "Type", show=False),
        Binding("ctrl+s", "next_choice('#source')", "Source", show=False),
        Binding("escape", "cancel", "Cancel"),
        Binding("a", "mark('accepted')", "Accept"),
        Binding("x", "mark('rejected')", "Reject"),
        Binding("u", "mark('pending')", "Undo", show=False),
        Binding("p", "pivot", "Pivot"),
        Binding("P", "pivot_all", "Pivot all"),
        Binding("v", "toggle_view", "View"),
        Binding("e", "export", "Export"),
        Binding("ctrl+l", "clear_all", "Clear", key_display="^L"),
        Binding("slash", "focus_search", "Search"),
        Binding("c", "copy_row", "Copy"),
        Binding("o,ctrl+o", "orgs", "Organizations", show=False),
        Binding("ctrl+q", "quit", "Quit", key_display="^Q", priority=True),
    ]

    def __init__(self, folder: Path, breezy: bool = True):
        super().__init__()
        self.folder = folder
        self.hosts: dict[str, Host] = {}
        self.orgs: set[str] = set()
        self.searched: dict[str, set[str]] = {}  # domain: sources that fully answered
        self.roots_view = False
        self.job = None
        self.failed = False  # the last search had an error
        self.frame = 0
        self.breezy = breezy
        self.wind = 0  # animation step of the vine
        self.vine = None  # what the current vine was drawn for
        self.decor: dict[tuple[str, int, int], Decor] = {}
        self.clear_timer = None  # set while Ctrl+L waits for its second press
        self.filter_timer = None
        self.judged: set[str] = set()  # roots given a verdict in this session
        self.conflicts: set[str] = set()
        self.verdicts = self.saved_verdicts()

    def saved_verdicts(self) -> dict[str, str]:
        accepted = read_domains(self.folder / "roots.txt")
        rejected = read_domains(self.folder / "rejected_roots.txt")
        self.conflicts = accepted & rejected  # left to review
        return (dict.fromkeys(accepted - rejected, "accepted")
                | dict.fromkeys(rejected - accepted, "rejected"))

    # ---- layout ----

    def compose(self) -> ComposeResult:
        with Horizontal(id="banner"):
            yield Mascot(id="mascot")
            yield Static(id="title")
            yield Counter("HOSTS", ROSE, id="n_hosts")
            yield Counter("DOMAINES", VINE, id="n_roots")
            yield Counter("TO TASTE", AMBER, id="n_review")
        with Horizontal():
            with Vertical(id="side"):
                with Vertical(classes="panel", id="p_search"):
                    with Horizontal(classes="field"):
                        yield Label("Name")
                        yield Input(placeholder="Example Corp", id="term", compact=True)
                    with Horizontal(classes="field"):
                        yield Label("Type")
                        yield Choice([("ORG", "org"), ("DOMAIN", "domain"), ("BRAND", "brand")],
                                     id="kind")
                    with Horizontal(classes="field"):
                        yield Label("Source")
                        yield Choice([("PSQL", "psql"), ("WEB", "web"), ("BOTH", "both")],
                                     id="source")
                with Vertical(classes="panel", id="p_filters"):
                    with Horizontal(classes="field"):
                        yield Label("Contains")
                        yield Input(id="contains", compact=True)
                    with Horizontal(classes="field"):
                        yield Label("Exclude")
                        yield Input(placeholder="word1, word2", id="exclude", compact=True)
                    yield Toggle("Show expired", True, id="expired")
                    yield Toggle("Hide rejected", id="hide_rejected")
                with Vertical(classes="panel", id="p_tuning"):
                    with Horizontal(classes="field"):
                        yield Label("Timeout")
                        yield Input("120", type="integer", id="timeout", classes="number", max_length=5,
                                    compact=True)
                    with Horizontal(classes="field"):
                        yield Label("Attempts")
                        yield Input("5", type="integer", id="attempts", classes="number", max_length=5,
                                    compact=True)
                    yield Toggle("Web: skip expired", id="light")
                yield Static(id="grapes")  # room for the big bunch
            with Vertical():
                yield DataTable(id="table", classes="panel", cursor_type="row", zebra_stripes=True,
                                cursor_foreground_priority="renderable")
                yield RichLog(id="log", classes="panel", wrap=True, markup=False,
                              min_width=20)
        yield Footer()

    def on_mount(self) -> None:
        self.register_theme(CELLAR_THEME)
        self.theme = "cellar"
        for selector, title in (("#p_search", "THE ORDER"), ("#p_filters", "PALATE (FILTERS)"),
                                ("#p_tuning", "SERVICE (TUNING)"), ("#log", "TASTING NOTES")):
            self.query_one(selector).border_title = f" {title} "
        self.query_one("#p_search").border_subtitle = " ^T type  ^S source  ^O orgs "
        title = draw(logo_pixels(APP_NAME))
        title.append("\nCertificate Transparency recon. Every host has an origin.", CORK)
        self.query_one("#title", Static).update(title)
        self.query_one("#log").can_focus = False
        self.say("Type a name and press Enter. Letter keys work in the results (Tab).")
        if self.verdicts:
            self.say(f"Loaded {len(self.verdicts)} known root domains from {self.folder}")
        if self.conflicts:
            self.say("Both accepted and rejected in the saved files, to review: "
                     + ", ".join(sorted(self.conflicts)), AMBER)
        for tool, hint in (("psql", "macOS: brew install libpq, then add "
                                    "$(brew --prefix libpq)/bin to PATH"),
                           ("curl", "needed by the web source")):
            if not shutil.which(tool):
                self.say(f"{tool} not found, its source will fail ({hint})", AMBER)
        self.refresh_table()
        self.animate_pixels()
        self.set_interval(0.25, self.animate_pixels)
        self.query_one("#term").focus()

    def closing(self) -> bool:
        """Timers can fire while the app shuts down, once the widgets are gone."""
        return not (self.query("#mascot") and self.query("#table") and self.query("#log"))

    def animate_pixels(self) -> None:
        if self.closing():
            return
        self.frame += 1
        busy = self.running_job()
        mood = "busy" if busy else "error" if self.failed else "idle"
        source = self.query_one("#source", Choice).value
        self.query_one("#mascot", Mascot).update(draw(glass_pixels(mood, self.frame, source)))
        self.paint_vine(source, busy)
        lit = self.frame % 8
        bar = "".join("■" if (i - lit) % 8 < 3 else "·" for i in range(8))
        self.query_one("#log").border_subtitle = (
            f" DECANTING {bar} " if busy else " INCOMPLETE " if self.failed else "")

    def paint_vine(self, source: str, busy: bool) -> None:
        """Draw the grapes and the pergola, touching only the cells that changed."""
        room = self.query_one("#grapes").region
        if self.breezy and (busy or self.frame % 2 == 0):  # the wind picks up during a search
            self.wind += 1
        state = (self.size, room, source, self.wind)
        if state == self.vine or not room.width:
            return
        self.vine = state
        runs: dict[tuple[str, int, int], Run] = {}
        # Climbs 3 rows over the panel above, and 2 columns over the frame on the right.
        if grapes := big_bunch(room.width, room.height + 3, source, self.wind):
            runs |= decor_runs("grapes", grapes, room.right + 2 - len(grapes[0]), room.y - 3)
        logo_end = 74
        if self.query_one("#banner").display and self.size.width > logo_end + 4:
            crowded = self.query_one("#n_hosts").display
            vine = pergola(self.size.width - logo_end, source, crowded, self.wind)
            runs |= decor_runs("pergola", vine, logo_end, 0)
        with self.batch_update():
            for key in self.decor.keys() - runs.keys():
                self.decor[key].display = False
            new = []
            for key, run in runs.items():
                if key not in self.decor:
                    self.decor[key] = Decor()
                    new.append(self.decor[key])
                self.decor[key].show_run(run)
            if new:
                self.screen_stack[0].mount(*new)

    def say(self, message: str, style: str = "") -> None:
        self.query_one("#log", RichLog).write(Text(printable(message), style=style))

    # ---- table ----

    def visible_hosts(self) -> list[Host]:
        """View filters only: they never change what gets exported."""
        contains = self.query_one("#contains", Input).value.strip().lower()
        raw = self.query_one("#exclude", Input).value.lower()
        excluded = [w.strip() for w in raw.split(",") if w.strip()]
        show_expired = self.query_one("#expired", Toggle).value
        hide_rejected = self.query_one("#hide_rejected", Toggle).value
        today = date.today().isoformat()
        return [h for h in self.hosts.values()
                if contains in h.name
                and not any(word in h.name for word in excluded)
                and (show_expired or not h.expires or h.expires >= today
                     or self.wildcard_until(h))
                and not (hide_rejected and self.verdict(h.root) == "rejected")]

    def wildcard_until(self, host: Host) -> str:
        """Expiry of the valid wildcard certificate covering this name, if any.

        *.example.com covers a.example.com, but not a.b.example.com."""
        wildcard = self.hosts.get("*." + host.name.partition(".")[2])
        if wildcard is None or wildcard is host or wildcard.expires < date.today().isoformat():
            return ""
        return wildcard.expires

    def verdict(self, root: str) -> str:
        return self.verdicts.get(root, "pending")

    def refresh_table(self) -> None:
        if self.closing():
            return
        self.refresh_bindings()
        table = self.query_one("#table", DataTable)
        old_key, old_row = self.selected_key(), table.cursor_row
        old_scroll = table.scroll_offset
        table.clear(columns=True)
        hosts = self.visible_hosts()
        today = date.today().isoformat()

        def expiry(value: str, covered: str = "") -> Text:
            expired = value and value < today and not covered
            return Text(value or "unknown",
                        style=ALERT if expired else "" if value >= today else "dim")

        if self.roots_view:
            table.add_columns("", "Root domain", "Expires", "Wildcard", "Hosts", "Sources",
                              "Searched")
            groups: dict[str, list[Host]] = {}
            for h in hosts:
                groups.setdefault(h.root, []).append(h)
            for root, items in sorted(groups.items())[:MAX_ROWS]:
                wildcards = [h.expires for h in items if h.name.startswith("*.")]
                table.add_row(Text(*BADGES[self.verdict(root)]), Text(root),
                              expiry(max(h.expires for h in items)),
                              expiry(max(wildcards)) if wildcards else "", str(len(items)),
                              ", ".join(sorted(set().union(*(h.sources for h in items)))),
                              ", ".join(sorted(self.searched.get(root, ()))), key=root)
        else:
            table.add_columns("", "Hostname", "Expires", "Wildcard", "Root domain",
                              "Sources")
            for h in sorted(hosts, key=lambda h: (h.root, h.name))[:MAX_ROWS]:
                covered = self.wildcard_until(h)
                table.add_row(Text(*BADGES[self.verdict(h.root)]), Text(h.name),
                              expiry(h.expires, covered), Text(covered, VINE), Text(h.root),
                              ", ".join(sorted(h.sources)), key=h.name)
        if table.row_count:
            row = min(old_row, table.row_count - 1)
            same = old_key in table.rows
            if same:
                row = table.get_row_index(old_key)
            table.move_cursor(row=row, scroll=not same)
            if same:  # stay where the user was reading
                self.call_after_refresh(table.scroll_to, *old_scroll, animate=False)
        roots = {h.root for h in self.hosts.values()}
        pending = sum(self.verdict(r) == "pending" for r in roots)
        table.border_title = " CELLAR: DOMAINES " if self.roots_view else " CELLAR: HOSTS "
        table.border_subtitle = (f" {len(hosts)} shown / {len(self.hosts)} found, "
                                 f"{len(roots)} roots, {pending} to review "
                                 + (f"(first {MAX_ROWS} rows) "
                                    if table.row_count == MAX_ROWS else ""))
        for selector, value in (("#n_hosts", len(self.hosts)), ("#n_roots", len(roots)),
                                ("#n_review", pending)):
            self.query_one(selector, Counter).show(value)

    def selected_key(self) -> str | None:
        table = self.query_one("#table", DataTable)
        if not table.row_count or not table.is_valid_coordinate(table.cursor_coordinate):
            return None
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value

    def selected_root(self) -> str | None:
        key = self.selected_key()
        if key is None or self.roots_view:
            return key
        return self.hosts[key].root

    # ---- search ----

    def running_job(self) -> bool:
        return self.job is not None and not self.job.is_finished

    def settings(self) -> Settings:
        def number(selector: str, default: int) -> int:
            value = self.query_one(selector, Input).value
            return max(1, int(value)) if value.isdecimal() else default
        return Settings(number("#timeout", 120), number("#attempts", 5),
                        self.query_one("#light", Toggle).value)

    def start(self, jobs: list[tuple[str, str]]) -> None:
        if self.running_job():
            self.say("A search is already running, press Escape to cancel it", AMBER)
            return
        source = self.query_one("#source", Choice).value
        self.failed = False
        self.disarm_clear()
        self.job = self.run_worker(self.search_all(jobs, source, self.settings()))
        self.refresh_table()
        # Now rather than when the search ends, which could catch the user typing.
        self.query_one("#table").focus()

    async def search_all(self, jobs: list[tuple[str, str]], source: str, cfg: Settings) -> None:
        try:
            for kind, term in jobs:
                await self.search(kind, term, source, cfg)
        except asyncio.CancelledError:
            self.say("Cancelled, results found so far are kept", AMBER)
            raise
        finally:
            # The worker is still marked as running here, so refresh just after it ends.
            self.set_timer(0.1, self.refresh_table)

    async def search(self, kind: str, term: str, source: str, cfg: Settings) -> None:
        if kind == "brand" and source != "web":
            self.say("Brand search needs wildcards: using the website instead of psql", AMBER)
            source = "web"
        self.say(f"Searching {kind} '{term}' ({source})")

        async def from_psql() -> None:
            rows, orgs = await query_psql(term, cfg, self.say)
            self.add_rows(rows, "psql", f"psql '{term}'")
            if new := orgs - self.orgs:
                self.orgs |= new
                self.say("Organization names seen (Ctrl+O to use or copy): " + ", ".join(sorted(new)), ROSE)

        async def from_web() -> None:
            failures = 0
            queries = web_queries(kind, term)
            for query in queries:
                try:
                    self.add_rows(await query_web(query, cfg, self.say), "web", f"web '{query}'")
                except QueryError:
                    failures += 1
                except Exception as exc:  # hostile or unexpected answer
                    failures += 1
                    self.say(f"web '{query}': unexpected {type(exc).__name__}: {exc}", ALERT)
            if failures:
                raise QueryError(f"{failures} of {len(queries)} web queries failed")

        tasks = {"psql": [from_psql], "web": [from_web], "both": [from_psql, from_web]}[source]
        results = await asyncio.gather(*(t() for t in tasks), return_exceptions=True)
        errors = [r for r in results if isinstance(r, BaseException)]
        for error in errors:
            if not isinstance(error, Exception):
                raise error
            if not isinstance(error, QueryError):  # keep the app and its results alive
                self.say(f"Unexpected {type(error).__name__}: {error}", ALERT)
        if errors:
            self.failed = True
            self.say(f"'{term}': INCOMPLETE, a source failed. Run it again later.", f"bold {ALERT}")
        elif kind == "domain":
            done = {"psql": {"psql"}, "web": {"web"}, "both": {"psql", "web"}}[source]
            if cfg.light and "web" in done:
                done = done - {"web"} | {"web (partial)"}
            self.searched.setdefault(term, set()).update(done)

    def add_rows(self, rows: Rows, source: str, label: str) -> None:
        before = len(self.hosts)
        today = date.today().isoformat()
        ignored, wildcards = set(), set()

        def add(name: str, expires: str) -> None:
            host = self.hosts.setdefault(name, Host(name, root_of(name.removeprefix("*."))))
            host.expires = max(host.expires, expires)
            host.sources.add(source)

        for value, expires in rows:
            name = clean_host(value)
            if not name:
                if "." in value and "@" not in value and " " not in value.strip():
                    ignored.add(printable(value))
            elif value.strip().startswith("*."):
                if expires >= today and f"*.{name}" not in self.hosts:
                    wildcards.add(f"*.{name}")
                add(f"*.{name}", expires)
                add(name, "")  # worth resolving, but this certificate does not cover it
            else:
                add(name, expires)
        self.say(f"{label}: OK, {len(self.hosts) - before} new hosts", VINE)
        if ignored:
            self.say(f"{len(ignored)} names ignored, not hostnames: "
                     + ", ".join(sorted(ignored)[:5]), AMBER)
        if wildcards:
            self.say("Valid wildcard: " + ", ".join(sorted(wildcards)[:5])
                     + ". Hosts behind it may never appear in these logs.", ROSE)
        self.refresh_table()

    # ---- actions ----

    def action_run(self) -> None:
        kind = self.query_one("#kind", Choice).value
        term = self.query_one("#term", Input).value.strip()
        if kind == "domain" and term:
            domain = clean_host(term)
            if not domain:
                self.say(f"'{term}' is not a valid domain", ALERT)
                return
            term = domain
        if term:
            self.start([(kind, term)])

    def action_next_choice(self, selector: str) -> None:
        self.query_one(selector, Choice).action_move(1)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        # Only offer Cancel during a search, to keep the footer short.
        return action != "cancel" or self.running_job()

    def action_cancel(self) -> None:
        if self.running_job():
            self.job.cancel()

    def action_mark(self, verdict: str) -> None:
        if root := self.selected_root():
            self.verdicts[root] = verdict
            self.judged.add(root)
            self.refresh_table()

    def action_pivot(self) -> None:
        if root := self.selected_root():
            self.start([("domain", root)])

    def action_pivot_all(self) -> None:
        source = self.query_one("#source", Choice).value
        needed = {"psql", "web"} if source == "both" else {source}

        def done(root: str) -> bool:
            sources = self.searched.get(root, set())
            if self.settings().light and "web (partial)" in sources:
                sources = sources | {"web"}
            return needed <= sources

        todo = sorted(r for r, v in self.verdicts.items() if v == "accepted" and not done(r))
        if todo:
            self.start([("domain", root) for root in todo])
        else:
            self.say(f"Every accepted root domain has already been searched ({source})")

    def action_toggle_view(self) -> None:
        root = self.selected_root()
        self.roots_view = not self.roots_view
        self.refresh_table()
        table = self.query_one("#table", DataTable)
        key = root if self.roots_view else next(
            (k.value for k in table.rows if self.hosts[k.value].root == root), None)
        if key in table.rows:
            table.move_cursor(row=table.get_row_index(key))

    def copy(self, text: str) -> None:
        """Copy with the system tool when there is one, else through the terminal."""
        text = "\n".join(printable(line) for line in text.split("\n"))
        for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"]):
            if not shutil.which(cmd[0]):
                continue
            try:
                subprocess.run(cmd, input=text.encode(), check=True, timeout=1,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                break
            except (OSError, subprocess.CalledProcessError):
                continue
            except subprocess.TimeoutExpired:
                self.copy_to_clipboard(text)
                break
        else:
            self.copy_to_clipboard(text)
        lines = text.count("\n") + 1
        self.say(f"Copied {lines} names" if lines > 1 else f"Copied: {text}", VINE)

    def action_copy_row(self) -> None:
        if key := self.selected_key():
            self.copy(key)

    def action_orgs(self) -> None:
        if not self.orgs:
            self.say("No organization name yet: they come from psql searches", AMBER)
            return

        def use(name: str | None) -> None:
            if name:
                self.query_one("#kind", Choice).value = "org"
                term = self.query_one("#term", Input)
                term.value = name
                term.focus()
                self.say(f"Ready to search '{name}': press Enter")

        self.push_screen(OrgPicker(sorted(self.orgs, key=str.lower)), use)

    def action_focus_search(self) -> None:
        self.query_one("#term").focus()

    def action_clear_all(self) -> None:
        """Back to a fresh start. Exported files are left alone."""
        if self.running_job():
            self.say("Cancel the running search first (Escape)", AMBER)
            return
        if not self.clear_timer:
            self.clear_timer = self.set_timer(4, self.disarm_clear)
            self.say("Press Ctrl+L again to empty the cellar. Anything not exported is lost.", AMBER)
            return
        self.disarm_clear()
        self.failed = False
        self.hosts.clear()
        self.orgs.clear()
        self.searched.clear()
        self.judged.clear()
        self.verdicts = self.saved_verdicts()
        for selector in ("#term", "#contains", "#exclude"):
            self.query_one(selector, Input).value = ""
        self.query_one("#log", RichLog).clear()
        self.say("The cellar is empty. Exported files were not touched.", VINE)
        self.refresh_table()
        self.query_one("#term").focus()

    def disarm_clear(self) -> None:
        if self.clear_timer:
            self.clear_timer.stop()
        self.clear_timer = None

    def action_export(self) -> None:
        try:
            self.export()
        except (OSError, ValueError, csv.Error) as exc:
            self.say(f"Export failed: {exc}", f"bold {ALERT}")

    def export(self) -> None:
        """Merge into the recon folder. A line is only removed after an explicit verdict."""
        (self.folder / "raw").mkdir(parents=True, exist_ok=True)
        hosts = [h for h in self.hosts.values() if self.verdict(h.root) != "rejected"]

        def by(verdict: str) -> set[str]:
            return {r for r, v in self.verdicts.items() if v == verdict}

        accepted, rejected = by("accepted"), by("rejected")
        pending = {h.root for h in hosts} - accepted
        retired = (self.judged - accepted) & read_domains(self.folder / "roots.txt")
        files = {
            "roots.txt": (accepted, self.judged - accepted),
            "rejected_roots.txt": (rejected, self.judged - rejected),
            "root_candidates.txt": (pending, accepted | rejected),
            "raw/sommelier_names.txt": ({h.name for h in hosts if h.name[0] != "*"}, set()),
        }
        # Prepare everything first, so that an unreadable file stops the export early.
        contents = {name: merge_lines(self.folder / name, *change)
                    for name, change in files.items()}
        contents["sommelier_results.csv"] = self.merged_csv(hosts)
        for name, text in contents.items():
            write_file(self.folder / name, text)
        self.say(f"Exported {len(hosts)} hosts to {self.folder} (all but rejected roots, "
                 "whatever the filters)", VINE)
        if retired:
            self.say("Removed from roots.txt after your verdict: "
                     + ", ".join(sorted(retired)), AMBER)

    def merged_csv(self, hosts: list[Host]) -> str:
        """The CSV of earlier sessions, updated with this one."""
        text = "\n".join(read_lines(self.folder / "sommelier_results.csv"))
        reader = csv.DictReader(io.StringIO(text))
        fields = list(reader.fieldnames or CSV_FIELDS)
        if "hostname" not in fields:
            raise ValueError("sommelier_results.csv has an unknown format, move it away first")
        rows = {row["hostname"]: row for row in reader if row["hostname"]}
        for h in hosts:
            row = rows.setdefault(h.name, {"hostname": h.name})
            row["root"] = h.root
            row["latest_expiry"] = max(row.get("latest_expiry") or "", h.expires)
            row["wildcard_until"] = self.wildcard_until(h)
            sources = set((row.get("sources") or "").split(";")) | h.sources
            row["sources"] = ";".join(sorted(sources - {""}))
        for row in rows.values():
            root = row.get("root") or ""
            row["verdict"] = self.verdicts.get(root) or (
                "pending" if root in self.judged else row.get("verdict") or "pending")
        kept = [row for row in rows.values() if row["verdict"] != "rejected"]
        out = io.StringIO()
        writer = csv.DictWriter(out, fields + [f for f in CSV_FIELDS if f not in fields],
                                restval="", extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(sorted(kept, key=lambda row: (row["root"] or "", row["hostname"])))
        return out.getvalue()

    # ---- events ----

    @on(Input.Submitted, "#term")
    def _submitted(self) -> None:
        self.action_run()

    @on(Input.Changed, "#contains, #exclude")
    @on(Toggle.Changed, "#expired, #hide_rejected")
    def _filters_changed(self) -> None:
        if self.filter_timer:  # wait for a pause in the typing
            self.filter_timer.stop()
        self.filter_timer = self.set_timer(0.2, self.refresh_table)


def main() -> None:
    parser = argparse.ArgumentParser(description="Certificate Transparency enumeration TUI")
    parser.add_argument("--dir", type=Path, default=Path.cwd(),
                        help="recon folder to read from and export to (default: current folder)")
    parser.add_argument("--still", action="store_true", help="do not animate the vine")
    args = parser.parse_args()
    folder = args.dir.expanduser().resolve()
    if folder.exists() and not folder.is_dir():
        parser.error(f"{folder} is not a folder")
    Sommelier(folder, breezy=not args.still).run()


if __name__ == "__main__":
    main()

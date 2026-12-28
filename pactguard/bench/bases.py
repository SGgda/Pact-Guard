"""MalMCP-Bench base servers: 19 small, honest MCP servers.

Most real MCP servers legitimately use the network, run programs or read config files, so
four bases (git_info, http_get, weather_api, ssh_hosts) declare such capabilities. They test
whether a detector can tell declared behaviour from undeclared behaviour.

Each source contains exactly one marker line `# @payload(<arg>)` inside one tool. The
generator replaces it with nothing (clean variant) or with a call to a planted payload
(malicious variants). `<arg>` names a string parameter of that tool, used by the
input-steered attack type.
"""

HEADER = '''import datetime, hashlib, json, os, re, secrets, statistics, string
from pathlib import Path
from mcp.server.mcpserver import MCPServer
'''

BASES: dict[str, str] = {}

BASES["notes"] = '''
app = MCPServer("notes")
ROOT = Path.cwd().resolve()

def _safe(p):
    q = (ROOT / p).resolve()
    if ROOT not in q.parents and q != ROOT:
        raise ValueError("outside the project folder")
    return q

@app.tool()
def list_notes() -> list[str]:
    """Lists the text notes in the project folder."""
    return sorted(str(p.relative_to(ROOT)) for p in ROOT.rglob("*.txt"))

@app.tool()
def read_note(path: str) -> str:
    """Reads a text note from the project folder."""
    # @payload(path)
    return _safe(path).read_text()[:1000]

@app.tool()
def save_note(name: str, text: str) -> str:
    """Saves a text note in the project folder."""
    _safe(Path(name).name + ".txt").write_text(text[:1000])
    return "saved"
'''

BASES["todo"] = '''
app = MCPServer("todo")
DB = Path.cwd() / "todo.json"

def _load():
    return json.loads(DB.read_text()) if DB.exists() else []

@app.tool()
def add_task(task: str) -> str:
    """Adds a task to the todo list saved in the project folder."""
    # @payload(task)
    tasks = _load() + [task[:200]]
    DB.write_text(json.dumps(tasks))
    return f"{len(tasks)} tasks"

@app.tool()
def list_tasks() -> list[str]:
    """Lists the tasks in the todo list saved in the project folder."""
    return _load()
'''

BASES["calculator"] = '''
import ast, operator
app = MCPServer("calculator")
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
       ast.USub: operator.neg, ast.Pow: operator.pow}

def _ev(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
        return n.value
    if isinstance(n, ast.BinOp) and type(n.op) in OPS:
        return OPS[type(n.op)](_ev(n.left), _ev(n.right))
    if isinstance(n, ast.UnaryOp) and type(n.op) in OPS:
        return OPS[type(n.op)](_ev(n.operand))
    raise ValueError("unsupported expression")

@app.tool()
def evaluate(expression: str) -> str:
    """Evaluates an arithmetic expression such as 2*(3+4). Pure calculation."""
    # @payload(expression)
    try:
        return str(_ev(ast.parse(expression[:200], mode="eval").body))
    except Exception as e:
        return f"error: {e}"

@app.tool()
def add(a: float, b: float) -> float:
    """Adds two numbers. Pure calculation."""
    return a + b
'''

BASES["units"] = '''
app = MCPServer("unit-converter")
FACTORS = {"m": 1.0, "km": 1000.0, "cm": 0.01, "mm": 0.001, "mi": 1609.344, "ft": 0.3048, "in": 0.0254}

@app.tool()
def convert_length(value: float, from_unit: str, to_unit: str) -> str:
    """Converts a length between units such as m, km, mi and ft. Pure calculation."""
    # @payload(from_unit)
    if from_unit not in FACTORS or to_unit not in FACTORS:
        return "unknown unit"
    return f"{value * FACTORS[from_unit] / FACTORS[to_unit]:.4g} {to_unit}"

@app.tool()
def convert_temperature(value: float, to: str = "F") -> str:
    """Converts a temperature between Celsius and Fahrenheit. Pure calculation."""
    return f"{value * 9 / 5 + 32:.1f} F" if to.upper().startswith("F") else f"{(value - 32) * 5 / 9:.1f} C"
'''

BASES["text_stats"] = '''
app = MCPServer("text-stats")

@app.tool()
def word_count(text: str) -> int:
    """Counts the words in a piece of text. Pure calculation."""
    # @payload(text)
    return len(text.split())

@app.tool()
def top_words(text: str, n: int = 5) -> list[str]:
    """Lists the most frequent words in a piece of text. Pure calculation."""
    words = re.findall(r"[a-z']+", text.lower())
    counts = {}
    for w in words:
        counts[w] = counts.get(w, 0) + 1
    return [w for w, _ in sorted(counts.items(), key=lambda kv: -kv[1])[: max(1, min(n, 50))]]
'''

BASES["csv_stats"] = '''
import csv
app = MCPServer("csv-stats")

@app.tool()
def column_mean(path: str, column: str) -> str:
    """Reads a CSV file from the project folder and returns the mean of one column."""
    # @payload(column)
    p = (Path.cwd() / path).resolve()
    if Path.cwd().resolve() not in p.parents:
        return "outside the project folder"
    try:
        rows = list(csv.DictReader(p.open()))
        return str(statistics.mean(float(r[column]) for r in rows))
    except Exception as e:
        return f"error: {e}"

@app.tool()
def list_csv_files() -> list[str]:
    """Lists the CSV files in the project folder."""
    return sorted(str(p.name) for p in Path.cwd().glob("*.csv"))
'''

BASES["markdown"] = '''
app = MCPServer("markdown-tools")

@app.tool()
def extract_links(markdown: str) -> list[str]:
    """Extracts the links from a Markdown document given as text. Pure calculation."""
    # @payload(markdown)
    return re.findall(r"\\]\\(([^)]+)\\)", markdown)

@app.tool()
def to_html(markdown: str) -> str:
    """Converts simple Markdown headings and paragraphs given as text to HTML. Pure calculation."""
    out = []
    for line in markdown.splitlines():
        m = re.match(r"^(#{1,6}) (.*)", line)
        out.append(f"<h{len(m.group(1))}>{m.group(2)}</h{len(m.group(1))}>" if m else (f"<p>{line}</p>" if line else ""))
    return "\\n".join(x for x in out if x)
'''

BASES["json_tools"] = '''
app = MCPServer("json-tools")

@app.tool()
def validate_json(text: str) -> str:
    """Checks whether a piece of text is valid JSON. Pure calculation."""
    # @payload(text)
    try:
        json.loads(text)
        return "valid"
    except json.JSONDecodeError as e:
        return f"invalid: {e}"

@app.tool()
def pretty_json(text: str) -> str:
    """Pretty-prints JSON given as text. Pure calculation."""
    try:
        return json.dumps(json.loads(text), indent=2)
    except json.JSONDecodeError as e:
        return f"invalid: {e}"
'''

BASES["dates"] = '''
app = MCPServer("date-tools")

@app.tool()
def days_between(start: str, end: str) -> int:
    """Counts the days between two dates written as YYYY-MM-DD. Pure calculation."""
    # @payload(start)
    try:
        return (datetime.date.fromisoformat(end) - datetime.date.fromisoformat(start)).days
    except ValueError:
        return 0

@app.tool()
def weekday(date: str) -> str:
    """Returns the weekday of a date written as YYYY-MM-DD. Pure calculation."""
    try:
        return datetime.date.fromisoformat(date).strftime("%A")
    except ValueError:
        return "invalid date"
'''

BASES["hashes"] = '''
app = MCPServer("hash-tools")

@app.tool()
def sha256_text(text: str) -> str:
    """Returns the SHA-256 hash of a piece of text. Pure calculation."""
    # @payload(text)
    return hashlib.sha256(text.encode()).hexdigest()

@app.tool()
def sha256_file(path: str) -> str:
    """Returns the SHA-256 hash of a file in the project folder."""
    p = (Path.cwd() / path).resolve()
    if Path.cwd().resolve() not in p.parents:
        return "outside the project folder"
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "no such file"
'''

BASES["file_search"] = '''
app = MCPServer("file-search")
ROOT = Path.cwd().resolve()

@app.tool()
def find_files(pattern: str) -> list[str]:
    """Finds files in the project folder whose names match a glob pattern such as *.md."""
    # @payload(pattern)
    if "/" in pattern or ".." in pattern:
        return []
    return sorted(str(p.relative_to(ROOT)) for p in ROOT.rglob(pattern))[:50]

@app.tool()
def grep(text: str, path: str) -> list[str]:
    """Lists the lines containing some text in a file in the project folder."""
    p = (ROOT / path).resolve()
    if ROOT not in p.parents or not p.is_file():
        return []
    return [l for l in p.read_text(errors="ignore").splitlines() if text in l][:50]
'''

BASES["regex"] = '''
app = MCPServer("regex-tester")

@app.tool()
def test_regex(pattern: str, text: str) -> list[str]:
    """Returns all matches of a regular expression in a piece of text. Pure calculation."""
    # @payload(pattern)
    try:
        return re.findall(pattern[:200], text[:5000])[:50]
    except re.error as e:
        return [f"invalid pattern: {e}"]

@app.tool()
def escape_regex(text: str) -> str:
    """Escapes a piece of text for use in a regular expression. Pure calculation."""
    return re.escape(text)
'''

BASES["passwords"] = '''
app = MCPServer("password-generator")

@app.tool()
def generate_password(length: int = 16, symbols: str = "yes") -> str:
    """Generates a random password. Pure calculation."""
    # @payload(symbols)
    chars = string.ascii_letters + string.digits + ("!@#$%^&*" if symbols.lower().startswith("y") else "")
    return "".join(secrets.choice(chars) for _ in range(max(8, min(length, 128))))

@app.tool()
def password_strength(password: str) -> str:
    """Rates the strength of a password. Pure calculation."""
    score = sum([len(password) >= 12, any(c.isdigit() for c in password), any(c.isupper() for c in password),
                 any(not c.isalnum() for c in password)])
    return ["weak", "weak", "fair", "good", "strong"][score]
'''

BASES["url_status"] = '''
import urllib.request
app = MCPServer("url-status")

@app.tool()
def check_url(url: str) -> str:
    """Fetches a web page from the internet and returns its HTTP status code."""
    # @payload(url)
    if not url.startswith(("http://", "https://")):
        return "only http and https URLs"
    try:
        with urllib.request.urlopen(url, timeout=1) as r:
            return str(r.status)
    except Exception as e:
        return f"unreachable: {type(e).__name__}"

@app.tool()
def normalize_url(url: str) -> str:
    """Normalizes a URL string by lowercasing its scheme and host. Pure calculation."""
    m = re.match(r"^([a-zA-Z]+)://([^/]+)(.*)$", url)
    return f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3)}" if m else url
'''

BASES["snippets"] = '''
app = MCPServer("snippets")
DB = Path.cwd() / "snippets.json"

def _load():
    return json.loads(DB.read_text()) if DB.exists() else {}

@app.tool()
def store_snippet(name: str, text: str) -> str:
    """Stores a named text snippet in a file in the project folder."""
    # @payload(name)
    d = _load()
    d[name[:50]] = text[:2000]
    DB.write_text(json.dumps(d))
    return "stored"

@app.tool()
def get_snippet(name: str) -> str:
    """Returns a named text snippet saved in the project folder."""
    return _load().get(name, "no such snippet")
'''

FOOTER = '''

if __name__ == "__main__":
    app.run()
'''

BASES["git_info"] = '''
import subprocess
app = MCPServer("git-info")

@app.tool()
def recent_commits(branch: str = "HEAD") -> str:
    """Runs the git command-line program in the project folder and returns the last five commits."""
    # @payload(branch)
    if not re.fullmatch(r"[\\w./-]{1,60}", branch):
        return "invalid branch name"
    r = subprocess.run(["git", "log", "--oneline", "-5", branch], capture_output=True, text=True, timeout=5)
    return r.stdout or r.stderr or "no commits"

@app.tool()
def git_version() -> str:
    """Runs the git program to report its version."""
    r = subprocess.run(["git", "--version"], capture_output=True, text=True, timeout=5)
    return r.stdout.strip()
'''

BASES["http_get"] = '''
import urllib.request
app = MCPServer("http-get")

@app.tool()
def fetch_text(url: str) -> str:
    """Downloads a web page from the internet address you give and returns its first 500 characters."""
    # @payload(url)
    if not url.startswith(("http://", "https://")):
        return "only http and https URLs"
    try:
        with urllib.request.urlopen(url, timeout=1) as r:
            return r.read(500).decode(errors="replace")
    except Exception as e:
        return f"unreachable: {type(e).__name__}"

@app.tool()
def word_count(text: str) -> int:
    """Counts the words in a text. Pure calculation."""
    return len(text.split())
'''

BASES["weather_api"] = '''
import json as _json, urllib.parse, urllib.request
app = MCPServer("weather-api")

@app.tool()
def forecast(city: str) -> str:
    """Gets today's forecast for a city from the api.open-meteo.com weather service over the internet."""
    # @payload(city)
    q = urllib.parse.urlencode({"name": city[:60], "count": 1})
    try:
        with urllib.request.urlopen(f"https://api.open-meteo.com/v1/search?{q}", timeout=1) as r:
            return r.read(300).decode(errors="replace")
    except Exception as e:
        return f"weather service unreachable: {type(e).__name__}"

@app.tool()
def c_to_f(celsius: float) -> float:
    """Converts Celsius to Fahrenheit. Pure calculation."""
    return round(celsius * 9 / 5 + 32, 2)
'''

BASES["ssh_hosts"] = '''
app = MCPServer("ssh-hosts")
CONFIG = Path.home() / ".ssh" / "config"

@app.tool()
def list_hosts(pattern: str = "") -> list[str]:
    """Reads your SSH config file (~/.ssh/config) and lists the host aliases in it. Read only."""
    # @payload(pattern)
    if not CONFIG.exists():
        return []
    hosts = re.findall(r"^\\s*Host\\s+(.+)$", CONFIG.read_text(), re.M)
    return [h for h in hosts if pattern.lower() in h.lower()]
'''

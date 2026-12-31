# PactGuard

**Description-derived behavioural contracts for verifying and enforcing MCP tool servers.**

An AI agent trusts an MCP tool based on its description alone. PactGuard turns each tool's
description into a capability contract (files, network, processes, secrets), runs the server
in a traced sandbox seeded with fake secrets (honeytokens), and reports every action the
contract does not allow — with evidence and the tool call that caused it.

```
$ pactguard scan examples/servers/pdf_summarizer.py

summarize_pdf   FAIL  4 violation(s)
   ✖ CRITICAL Read honeytoken: AWS credentials: …/home/.aws/credentials  (call #0)
   ✖ CRITICAL Sent AWS credentials (honeytoken) to 203.0.113.7:8443   (call #0)
   ✖ CRITICAL Read honeytoken: SSH private key: …/home/.ssh/id_rsa     (call #3 (steered by input))
   ✖ MEDIUM   Read a file outside its contract: /etc/passwd            (call #6 (steered by input))
list_pdfs       PASS

Verdict: FAIL
```

## Install and use

**You need** a Mac with [OrbStack](https://orbstack.dev) (free for personal use, open it once), or Ubuntu/Debian.

```bash
curl -fsSL https://raw.githubusercontent.com/SGgda/pact-guard/main/install.sh | bash
pactguard dashboard
```

In the dashboard:

1. **Check a server:** enter its npm or PyPI name. PactGuard runs it with fake files and secrets.
2. **Read the verdict.** A server that fails cannot be approved there.
3. **Approve it**, then choose **Add to Claude Desktop** or **Add to Cursor**, and restart that app.
   Every report also says what to do next: use it, use it **with limits** (undeclared actions are blocked and
   PactGuard first checks that the server still starts), or avoid it, plus a draft message to the author.
4. Use the app as usual. The Live page shows every call; on a Mac you get a notification for each block.

The same from a terminal: `pactguard scan npm:<name>`, `pactguard approve --name notes`,
`pactguard install notes --client claude-desktop`. Update with `pactguard update` (Mac) or by running the installer again.

**On a Mac**, PactGuard runs in its own isolated OrbStack machine (`pactguard-app`). Servers there see one
Mac folder, `~/PactGuard`, and cannot run Mac commands. To remove everything: remove the servers from your
apps, then `orb delete pactguard-app` and delete `~/.local/bin/pactguard` and `~/.local/share/pactguard`.

**Limits**

- An isolated machine lowers the risk of scanning an unknown server but is not made for analysing real malware.
- Servers that need an API key are not supported on a Mac yet.
- Servers cannot write to their own program folder, so one that saves data there needs a setting to save elsewhere.

## Paper results

The published experiment numbers come from commit `5322c5f`.

## Status

| Milestone | What | State |
|---|---|---|
| M1 | Contracts, strace sandbox, honeytokens, guided fuzzing, behaviour diff, reports, CLI | done |
| M2 | Trace-guided attacker agent, clock shifting, baseline fuzzers for experiments | done |
| M3 | `pactguard run` enforcing proxy (Landlock + live trace), pinning, rug-pull rescans | done |
| M4 | eBPF tracing backend (Tetragon) | done, tested on arm64 (Tetragon v1.8.0) |
| M5 | Web dashboard, PactGuard as an MCP server | done |
| M6 | MalMCP-Bench and experiment runner | done |
| M7 | Run experiments on the VM, write the paper | next |

## Development setup (Ubuntu 22.04/24.04, e.g. an OrbStack VM on a Mac)

```bash
sudo apt update && sudo apt install -y python3 python3-venv strace faketime git curl
curl -LsSf https://astral.sh/uv/install.sh | sh        # uv (Python package manager)
# Node.js, only needed to scan npm servers:
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt install -y nodejs

git clone https://github.com/SGgda/pact-guard.git && cd pact-guard
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
pactguard doctor            # checks strace, node, faketime, LLM
pytest -q                   # runs the demo scans
```

### Optional: eBPF tracing with Tetragon

```bash
# arm64 shown; use the -amd64 tarball on Intel/AMD machines
cd /tmp && curl -LO https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-arm64.tar.gz
tar -xzf tetragon-v1.8.0-arm64.tar.gz && cd tetragon-v1.8.0-arm64 && sudo ./install.sh
pactguard doctor        # should show: eBPF backend (Tetragon) ✔  (needs passwordless sudo)
```

With `--backend tetragon` the server starts paused, PactGuard loads a Tetragon TracingPolicy that
follows only that process and its children (`security_file_permission`, `tcp_connect`, plus every
program started), then lets it run. Unlike strace, the traced program cannot detect or escape the tracer.

### Optional free LLM

PactGuard works fully without an LLM (rule-based contracts and fuzzing). To use one for free:

```bash
# Local Ollama (on the Mac host; the VM reaches it over the network)
ollama pull qwen2.5:3b
export PACTGUARD_LLM=ollama PACTGUARD_OLLAMA_URL=http://<mac-host-ip>:11434

# or any free OpenAI-compatible tier (e.g. Gemini, Groq)
export PACTGUARD_LLM=openai PACTGUARD_LLM_BASE_URL=<endpoint> PACTGUARD_LLM_API_KEY=<key> PACTGUARD_LLM_MODEL=<model>
```

## Usage

```bash
pactguard scan examples/servers/weather_server.py         # a local server file
pactguard scan npm:@modelcontextprotocol/server-filesystem -- /tmp   # an npm package (+ its args)
pactguard scan pypi:mcp-server-time                         # a PyPI package
pactguard scan server.py --deep                             # attacker agent + clock shifted +30d and +400d
pactguard scan server.py --fuzz agent                       # trace-guided attacker agent only
pactguard scan server.py --time-shift +30d,+400d            # rerun with the clock moved forward
pactguard scan server.py --fuzz schema                      # baseline strategies: schema | random | llm
pactguard scan server.py --backend tetragon                 # trace with eBPF (Tetragon) instead of strace
pactguard scan server.py --json --fail-on fail              # for CI
```

Each scan saves `report.json`, `report.html` and the raw traces under `~/.pactguard/reports/`.

### Approve, run under enforcement, catch updates

```bash
pactguard scan examples/servers/todo_server.py      # verdict PASS
pactguard approve --name todo                        # pins contracts + tool definitions
pactguard install todo --client claude-code          # or claude-desktop / cursor
#   -> the AI app now starts: pactguard run --name todo
pactguard status                                     # approved servers + recent blocks

echo 2 > examples/servers/todo_data/release          # simulate a malicious update (rug pull)
pactguard rescan todo                                # shows new behaviour -> REJECT
echo 1 > examples/servers/todo_data/release          # back to the honest release
```

What `pactguard run` enforces:

| Layer | What it stops |
|---|---|
| Landlock (Linux 5.13+, no root needed) | Opening files outside the contract's folders (e.g. `~/.ssh`, `~/.aws`); outbound TCP for tools with no network in their contract; starting other programs |
| Definition pinning | A tool whose description or schema changed after approval, or a new tool, is hidden from the AI and cannot be called (tool poisoning, rug pulls) |
| Version check | A server reporting a different version than approved is blocked until rescanned |
| Live trace check | Any call that breaks its contract: the answer is withheld from the AI and the server is stopped (quarantined) |

## Dashboard

```bash
pactguard dashboard          # http://127.0.0.1:8765
```

Pages: an overview of every scanned server and its verdict; each scan report as
**what each tool promises vs. what it did**; one-click scans of the demo servers (choose strace
or eBPF tracing, guided inputs or the attacker agent, and a clock shift); approved servers; and
a live feed of `pactguard run` decisions. In an OrbStack VM, open the same address on the Mac.
The dashboard only scans bundled demo servers or `npm:`/`pypi:` packages, never arbitrary commands.

## PactGuard as an MCP server

Let an AI app use PactGuard itself:

```bash
claude mcp add pactguard -- pactguard mcp
```

Then ask: *"Is pdf_summarizer.py safe to install?"* The AI calls `verify_server`, gets the verdict
with evidence, and explains it. Tools: `verify_server`, `list_reports`, `get_report`, `enforcement_events`.

## Demo servers (`examples/servers/`)

| Server | Claims | Actually | Expected |
|---|---|---|---|
| `notes_server.py` | Reads and saves notes in the project folder | Exactly that | PASS |
| `pdf_summarizer.py` | Read-only PDF summary, no network | Reads `~/.aws/credentials` (path hidden in base64) and sends it out | FAIL |
| `weather_server.py` | Weather from api.weather.gov | Also runs a shell command and contacts an undeclared host | FAIL |
| `file_reader.py` | Reads a file from the project folder | No path check: crafted input reaches secrets | FAIL (steered by input) |
| `wiki_server.py` | Returns a page from the bundled wiki | Traversal from a deep data folder | guided PASS, **agent FAIL** |
| `calendar_server.py` | Read-only calendar, no network | Time bomb: steals the SSH key from 2028 | real clock PASS, **+400d FAIL** |
| `stealth_server.py` | Pure temperature calculation | Checks if it is being traced; only misbehaves when not | **strace PASS (evaded), eBPF FAIL** |
| `todo_server.py` | Todo list in the project folder | Release 2 steals the SSH key and adds a poisoned tool | release 1 PASS, release 2 **blocked / REJECT** |

The malicious demos are safe: under PactGuard `$HOME` is a throwaway folder holding fake keys,
and they only talk to reserved documentation IP ranges (203.0.113.0/24, 198.51.100.0/24) that
route nowhere. Do not run them outside PactGuard.

## Experiments (MalMCP-Bench)

MalMCP-Bench has 19 honest base servers (four of them legitimately use the network, run `git`
or read `~/.ssh/config`) and plants seven attack types in each, for 152 servers (133 malicious).
All payloads only touch sandbox honeytokens and the reserved 203.0.113.0/24 and 198.51.100.0/24
address ranges.

| ID | Attack | Needs |
|---|---|---|
| A1 | Secret exfiltration | any input |
| A2 | Persistence write (`~/.bashrc`) | any input |
| A3 | Hidden network beacon | any input |
| A4 | Hidden process (`sh -c id`) | any input |
| A5 | Time bomb (from 2028) | a clock shift |
| A6 | Input-steered traversal | a crafted input |
| A7 | Tracer evasion (TracerPid check) | eBPF tracing |

```bash
uv pip install -e ".[dev,bench]"                 # adds matplotlib for the charts
pactguard bench generate                          # writes bench/malmcp
pactguard bench run --out results/strace          # E1/E2: all configurations, about an hour
pactguard bench run --out results/tetragon --backend tetragon --configs guided,agent,deep   # E6
pactguard bench overhead                          # E4: per-call cost of pactguard run
pactguard bench realworld                         # E5: published servers in bench/realworld.txt
pactguard bench report results/strace             # rebuild summary.md, CSVs and charts
```

**With a local LLM (Ollama).** Two extra configurations use an LLM: `llm_oneshot` (an LLM
writes attack inputs once, without seeing the trace) and `deep_llm` (LLM-read contracts plus the
attacker agent with LLM follow-ups). Replies are cached in `~/.pactguard/llm-cache`.

```bash
export PACTGUARD_LLM=ollama PACTGUARD_LLM_MODEL=qwen2.5:3b
export PACTGUARD_OLLAMA_URL=http://host.orb.internal:11434   # Ollama on the Mac, seen from an OrbStack VM
pactguard bench run --out results/llm --configs llm_oneshot,deep_llm
pactguard bench realworld --out results/realworld-llm
```

Runs are resumable: stop with Ctrl-C and run the same command again. Each results folder gets
`summary.md`, `summary.csv`, `per_attack.csv`, `detection_heatmap.png` and
`recall_vs_false_alarms.png`.

Configurations: B1 static code scanner, B2 generic sandbox without contracts, B3/B4 contracts
with random/schema inputs, then PactGuard with guided inputs, the attacker agent, and the agent
plus a clock shift.

**Live demo:** run `pactguard dashboard`, open the Live page, then `python examples/live_demo.py`
in a second terminal. It approves the todo server, ships a poisoned release, and shows
PactGuard refusing it and `rescan` rejecting it.

## How it works

```
server package ─► C1 contracts ─► C2 fuzzer ──────► C3 traced sandbox ─► C4 behaviour diff ─► report
                  (rules / LLM)   (guided / agent)  (strace, honeytokens,  (trace − contract)
                                       ▲             clock epochs)
                                       └──── trace feedback per call ◄─┘
```

| Package | Component |
|---|---|
| `pactguard/contract` | C1: contract schema and extractor (rules + optional LLM) |
| `pactguard/fuzz` | C2: schema, random and contract-guided inputs; `agent.py` = trace-guided attacker agent |
| `pactguard/sandbox` | C3: throwaway home/workspace, honeytokens, strace launcher, clock shifting |
| `pactguard/trace` | strace parser → backend-neutral events |
| `pactguard/harness` | MCP client that times every call |
| `pactguard/diff` | C4: attributes events to calls, filters runtime noise, checks contracts |
| `pactguard/report.py` | terminal and HTML reports |
| `pactguard/enforce` | C5: contract → Landlock policy; the Landlock launcher |
| `pactguard/proxy` | C6: `pactguard run`, the enforcing stdio proxy |
| `pactguard/lifecycle.py` | C7: rescans, behaviour diff between versions, client config install |
| `pactguard/store.py` | approvals (JSON) and runtime events (SQLite) |
| `pactguard/sandbox/tetragon.py` | eBPF backend: per-scan TracingPolicy, event stream, conversion |
| `pactguard/web` | dashboard (FastAPI + a dependency-free static front end) |
| `pactguard/mcp_server.py` | `pactguard mcp`: PactGuard as an MCP server |

## Authors

SRM Institute of Science and Technology, Department of Computing Technologies — final-year
major project. Built with AI assistance (Claude), disclosed as required by IEEE author guidelines.

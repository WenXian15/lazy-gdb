# lazy-gdb

A keyboard-driven, `lazygit`-style terminal user interface (TUI) for GDB written in Rust, featuring an embedded **Model Context Protocol (MCP)** server for live human–AI co-debugging with **Antigravity CLI (`agy`)**.

Instead of running an invisible headless debugger in a background shell, `lazy-gdb` owns a single `gdb --interpreter=mi3` session and serves both the human operator (via Ratatui) and `agy` (via Streamable HTTP MCP) simultaneously. Every breakpoint, step, variable watch, and inline annotation made by `agy` renders live inside your TUI.

---

## Core Architecture

```text
                    ┌─────────────────────────────┐
                    │   Antigravity CLI (agy)     │
                    └──────────────┬──────────────┘
                                   │ MCP (Streamable HTTP)
                                   │ http://127.0.0.1:8080/mcp
                                   ▼
┌───────────────────┐    ┌─────────────────────────┐    ┌───────────────────────┐
│  Ratatui TUI      │◄──►│  Shared AppState &      │◄──►│  GDB/MI3 Driver       │
│  (Keyboard Input) │    │  Control Baton Mutex    │    │  (gdb -i=mi3)         │
└───────────────────┘    └─────────────────────────┘    └───────────┬───────────┘
                                                                    │
                                                        ┌───────────▼───────────┐
                                                        │  Target Process + PTY │
                                                        │  (-inferior-tty-set)  │
                                                        └───────────────────────┘
```

### Design Principles
1. **Single Shared Session:** Both keyboard shortcuts and MCP tool calls serialize through the same token-correlated GDB/MI3 command queue and mutate a shared `Arc<RwLock<AppState>>`.
2. **Explicit Control Baton (`USER` vs. `AI`):** Active border colors and the footer badge clearly indicate whether the human user or `agy` currently drives execution. Pressing `Esc` immediately interrupts GDB (`-exec-interrupt`) and reclaims control for the user.
3. **Isolated Inferior I/O:** Target `stdout`/`stderr` is routed through a dedicated pseudo-terminal (`-inferior-tty-set /dev/pts/X`) into a sub-pane so program output never corrupts the TUI.
4. **Gated Mutation Safety:** Read-only inspection and single-stepping tools execute immediately while logging to the AI Feed; state-mutating tools (memory writes, inferior function calls, arbitrary MI commands) block on an interactive `[y] Approve / [n] Deny` modal in the TUI.

---

## Tech Stack

| Layer | Crate / Tool | Purpose |
| :--- | :--- | :--- |
| **TUI & Terminal** | `ratatui`, `crossterm` | Immediate-mode layout rendering, double-buffered diffing, async key stream |
| **Async Runtime** | `tokio`, `futures` | Multiplexing keyboard events, GDB/MI stdout, PTY output, and MCP requests |
| **CLI Parsing** | `clap` | Target binary path, forwarded inferior arguments, and `--mcp-addr` flag |
| **MCP Server** | `rmcp`, `axum`, `schemars` | Streamable HTTP MCP server with macro-derived JSON schemas |
| **PTY Isolation** | `portable-pty` | Allocating `/dev/pts/X` for clean target `stdout`/`stderr` capture |
| **Syntax Highlighting** | `syntect` | Cached syntax highlighting for source files in the main preview pane |

---

## Repository Structure

```text
lazy-gdb/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs      # CLI args, terminal lifecycle, tokio::select! main loop
    ├── state.rs     # AppState, ControlBaton, panels, watchlists, AI annotations
    ├── gdb.rs       # Async GDB/MI3 child driver, token map, MI record parser
    ├── pty.rs       # PTY allocation and async reader feeding Target Output pane
    ├── mcp.rs       # rmcp tool router, timeout handling, approval channel integration
    ├── modal.rs     # Popups: MCP confirmation, watch/breakpoint input, ':' raw GDB, '?' help
    └── ui.rs        # Ratatui 5-panel accordion sidebar + dynamic right pane + footer
```

---

## TUI Layout Specification

The layout uses an **asymmetric two-column split** (~35% left accordion sidebar, ~65% right dynamic preview pane) above a 1-line status and Control Baton bar.

```text
┌───────────────────────────┬────────────────────────────────────────────────┐
│ [1] Session & Baton       │ [0] Source: parser.c:114        [Follow-AI: ON] │
│ app (4182) • SIGSEGV      │  111   uint16_t parse_frame(pkt_t *pkt) {      │
├───────────────────────────┤  112       hdr_t *hdr = (hdr_t *)pkt->buf;     │
│ [2] Threads & Frames      │  113   ●   if (!hdr) return ERR_NULL;          │
│ > #0 parse_frame :114 [AI]│ ->114  ◆   uint16_t len = hdr->size - 4;       │
╞═══════════════════════════╡     ↳ // [agy] underflows to 0xFFFF if size<4  │
│ [3] Locals─Watches─Regs   │  115       memcpy(out, pkt->payload, len);     │
│ > pkt      = 0x7fffe1a0   │  116       return OK;                          │
│   hdr->size= 2            │  117   }                                       │
│ * len      = 65534 (0xfffe) ────────────────────────────────────────────── │
│ [AI] hdr->flags = 0x04    │ [Target PTY / GDB Console]                     │
╞═══════════════════════════╡ [recv] pkt #49: size=2 flags=0x04              │
│ [4] Breakpoints           │ Program received signal SIGSEGV, Segmentation  │
│ ● main:48  ◆[AI] parser:114 fault at memcpy() -> __memmove_avx_unaligned   │
├───────────────────────────┤                                                │
│ [5] AI Co-Pilot & Feed    │                                                │
│ 2 hypotheses • 4 MCP calls│                                                │
└───────────────────────────┴────────────────────────────────────────────────┘
 [1-5]panel [n]ext [s]tep [c]ont [b]reak [w]atch [F]ollow [:]cmd │ BATON: USER
```

### Left Sidebar Panels (`[1]`–`[5]`)
Only the active sidebar panel expands vertically (`Constraint::Min(8)`); inactive panels collapse to 3-line summaries. Panels with sub-tabs switch views via `[` and `]`.

* **`[1] Session & Baton`:** Binary name, PID/target status, stop reason, current Control Baton (`USER` in Green vs. `AI` in Cyan), and 1-line summary of `agy`'s current goal.
* **`[2] Threads & Frames` (Tabs: `Frames` | `Threads`):** Call stack (`#0`, `#1`, ...). Frames inspected by `agy` show an `[AI]` tag. Selecting a frame previews its source and locals in `[0]` and `[3]`.
* **`[3] Locals & Watches` (Tabs: `Locals` | `Watches` | `Registers`):**
  * Variables changed on the most recent step are prefixed with `*` and highlighted in yellow.
  * Expressions added by `agy` appear inline with `[AI]` (`Space` pins/keeps, `d` deletes).
* **`[4] Breakpoints` (Tabs: `Breakpoints` | `Watchpoints`):** User breakpoints render with `●` (enabled) / `○` (disabled); AI-placed breakpoints render with `◆ [AI]`. `Space` toggles enable/disable; `d` deletes.
* **`[5] AI Co-Pilot & Feed` (Tabs: `Agent Feed` | `Hypotheses` | `GDB/MCP Log`):**
  * `Agent Feed`: Live stream of MCP tool invocations and concise results.
  * `Hypotheses`: Ranked root-cause theories logged by `agy` (`[TESTING]`, `[RULED OUT]`, `[CONFIRMED]`).
  * `GDB/MCP Log`: Raw MI3 and JSON-RPC messages for troubleshooting.

### Right Main Pane (`[0]`)
* **Code & Disassembly View (when `[1]`, `[2]`, or `[4]` is focused):**
  * Displays syntax-highlighted source code around `$pc`.
  * Automatically falls back to disassembly (`-data-disassemble`) centered on `$pc` when debug symbols or source files are missing.
  * Renders inline virtual ghost-text annotations (`↳ // [agy] ...`) directly beneath lines annotated via `gdb_annotate_line`.
  * Pressing `Enter` toggles **Line-Cursor Mode** (`j`/`k` navigation inside source to toggle breakpoints with `b` or add watches with `w`).
* **Inspector View (when `[3]` is focused):** Expanded struct/pointer inspection or hex/ASCII memory view.
* **AI Analysis View (when `[5]` is focused):** Full root-cause write-up and proposed unified diff patch.
* **Bottom Sub-Pane:** Split/tabbed view for isolated **Target PTY Output** and **GDB Console Output**.

### Gated Tool Confirmation Modal
When `agy` calls a mutating MCP tool, a centered modal pauses the MCP handler via a `tokio::sync::oneshot` channel until the user responds:

```text
┌──────────────────────────────────────────────┐
│ Confirm MCP Tool Call from agy               │
├──────────────────────────────────────────────┤
│ Tool:   gdb_write_memory                     │
│ Target: 0x7fffffffe1a4 (hdr->size)           │
│ Value:  0x0008                               │
├──────────────────────────────────────────────┤
│ [y] Approve   [n] Deny                       │
└──────────────────────────────────────────────┘
```

---

## Keybindings

| Key | Context | Action |
| :--- | :--- | :--- |
| `1`–`5` / `Tab` | Global | Focus & expand sidebar panel `[1]`–`[5]` / cycle panels |
| `[` / `]` | Global | Switch sub-tabs inside active sidebar panel |
| `Enter` | Left Sidebar | Toggle focus into Right Main Pane (`[0]`) line cursor |
| `+` / `_` | Global | Cycle pane expansion (normal / half-screen / fullscreen) |
| `j` / `k` / `↑` / `↓` | Active List / Line Cursor | Move selection or source line cursor |
| `r` | Global | Start or restart target (`-exec-run`) |
| `n` / `s` / `f` / `c` | Global | Step over (`next`), step into (`step`), step out (`finish`), `continue` |
| `Esc` | Global (AI Active) | Interrupt execution (`-exec-interrupt`) and reclaim `BATON: USER` |
| `F` | Global | Toggle `Follow-AI` auto-tracking in the source pane |
| `b` | Main Pane / `[4]` | Toggle breakpoint on current `$pc` or cursor line |
| `w` | Global / `[3]` | Open modal to add a watch expression |
| `Space` / `d` | `[3]` Watches / `[4]` BPs | Enable/disable or pin item / delete item |
| `:` | Global | Open modal prompt for raw GDB command |
| `/` | Active Panel | Filter items in current list |
| `?` | Global | Toggle keybinding cheatsheet modal |
| `q` | Global | Quit `lazy-gdb` cleanly and restore terminal state |

---

## Embedded MCP Server Specification (`agy` Integration)

The MCP server listens on Streamable HTTP (`127.0.0.1:8080/mcp` by default). All execution commands enforce a configurable timeout (default `10s`) so an unhit breakpoint in `gdb_continue` returns `"Status: still running (timeout)"` rather than hanging the agent.

### Auto-Approved Tools
| Tool | Arguments | Behavior |
| :--- | :--- | :--- |
| `gdb_get_context` | *(none)* | Returns stop reason, `file:line`, source snippet (±10 lines), stack frames, locals, and breakpoints in one round-trip. |
| `gdb_next` | *(none)* | Executes `-exec-next` and waits for `*stopped` (with timeout). |
| `gdb_step` | *(none)* | Executes `-exec-step` and waits for `*stopped` (with timeout). |
| `gdb_finish` | *(none)* | Executes `-exec-finish` and waits for `*stopped` (with timeout). |
| `gdb_continue` | `timeout_secs?: u64` | Executes `-exec-continue` and waits up to `timeout_secs` (default `10`). |
| `gdb_add_breakpoint` | `file: String, line: usize, condition?: String, hardware?: bool` | Inserts breakpoint (`-break-insert`, `-h` if hardware; `line=0` accepts raw symbol/`*0xaddr`) and marks it `◆ [AI]` in `[4]`. |
| `gdb_remove_breakpoint` | `id: usize` | Removes breakpoint (`-break-delete`). |
| `gdb_backtrace` | `max_frames?: usize` | Returns formatted stack frames (`-stack-list-frames`). |
| `gdb_locals` | `frame?: usize` | Selects frame if provided and returns local variables (`-stack-list-variables`). |
| `gdb_eval` | `expr: String` | Evaluates expression (`-data-evaluate-expression`) and logs to `[5]`. |
| `gdb_add_watch` | `expr: String` | Pins expression in `[3] Watches` tagged with `[AI]`. |
| `gdb_read_memory` | `addr: String, len: usize` | Reads raw bytes (`-data-read-memory-bytes`) formatted as hex + ASCII. |
| `gdb_registers` | *(none)* | Reads general-purpose CPU registers (`-data-list-register-values x`). |
| `gdb_annotate_line` | `file: String, line: usize, note: String` | Renders inline ghost-text `↳ // [agy] <note>` beneath `file:line`. |
| `gdb_log_hypothesis` | `id: String, status: String, summary: String` | Adds or updates a ranked hypothesis in `[5] Hypotheses`. |

### Human-Gated Tools (Requires `[y]` Modal Approval)
| Tool | Arguments | Behavior |
| :--- | :--- | :--- |
| `gdb_write_memory` | `addr: String, hex_bytes: String` | Prompts user in TUI modal before executing `-data-write-memory-bytes`. |
| `gdb_call_function` | `expr: String` | Prompts user in TUI modal before evaluating a function call in the inferior. |
| `gdb_raw_mi` | `command: String` | Prompts user in TUI modal before sending an arbitrary MI command. |

---

## Usage & Connecting `agy`

### 1. Build and Run
```bash
cargo build --release
./target/release/lazy-gdb ./path/to/debug_binary -- --target-arg1 foo
```

#### Remote / QEMU Debugging (`--remote`)
Start QEMU (or `gdbserver`) in one terminal, then connect `lazy-gdb` in another:
```bash
# Terminal 1: QEMU halted at boot with GDB stub on :1234
qemu-system-aarch64 ... -s -S
# (or user-mode: qemu-aarch64 -g 1234 ./my_arm_elf)

# Terminal 2: Auto-connect lazy-gdb with local ELF symbols
./target/release/lazy-gdb --gdb-path gdb-multiarch --remote 127.0.0.1:1234 ./my_arm_elf

# For `gdbserver --multi :1234` (supports `r` / restarting):
./target/release/lazy-gdb --remote 127.0.0.1:1234 --extended-remote ./my_elf
```
*(In `--remote` mode, `lazy-gdb` auto-connects via `-target-select remote`, populates registers/frames/disassembly immediately, always uses `-exec-continue` for `c`/`gdb_continue`, and detaches cleanly on `q` so QEMU stays running.)*

### 2. Configure Antigravity (`agy`)
Add `lazy-gdb` to your `agy` MCP configuration:
```json
{
  "mcpServers": {
    "lazy-gdb": {
      "url": "http://127.0.0.1:8080/mcp"
    }
  }
}
```

### 3. Co-Debugging Workflow
1. Launch `lazy-gdb ./my_app` and set an initial breakpoint with `b` + `r` (or let `agy` start execution).
2. Prompt `agy`: *"Call `gdb_get_context`, investigate why `parse_frame` crashes, and annotate the root cause with `gdb_annotate_line`."*
3. Watch `BATON: AI (agy)` activate in the footer, inspect `agy`'s tool calls and hypotheses in `[5]`, or press `Esc` at any moment to take back control.

---

## Implementation Milestones (Agent Build Plan)

- [x] **Phase 1 — Core GDB/MI3 & State (`src/state.rs`, `src/gdb.rs`, `src/main.rs`):**
  - Implement token-correlated MI3 command/response matching (`oneshot` channels), async `*running` / `*stopped` / `~console` event handling, frame/variable/breakpoint refresh on stop, and step-diff detection (`changed: bool`).
- [x] **Phase 2 — PTY Isolation (`src/pty.rs`):**
  - Allocate a PTY via `portable-pty`, pass `-inferior-tty-set <slave_name>` to GDB on startup, and stream inferior output into `AppState::pty_lines`.
- [x] **Phase 3 — `lazygit`-Style Ratatui UI (`src/ui.rs`, `src/modal.rs`):**
  - Implement the 35%/65% split, 5 accordion panels (`[1]`–`[5]`) with `[` / `]` sub-tabs, `syntect` source highlighting, automatic `-data-disassemble` fallback when source is unavailable, `Enter` line-cursor mode, inline `ai_annotations`, and modal popups (`:`, `w`, `?`).
- [x] **Phase 4 — Embedded `rmcp` Server & Approval Gate (`src/mcp.rs`):**
  - Implement all auto-approved and human-gated MCP tools over `axum` + `StreamableHttpService`, execution timeouts on `gdb_continue`, `ControlBaton::Ai` state transitions, and the `[y] Approve / [n] Deny` modal bridge.
- [x] **Phase 5 — Verification:**
  - Include a sample buggy C program (`examples/crash_demo.c`) compiled with `-g -O0` and verify end-to-end stepping, PTY output capture, and live MCP tool execution.

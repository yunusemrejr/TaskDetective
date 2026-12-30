# TaskDetective

Native Linux C + GTK3 task and hardware monitor built to be simpler to read and faster to act on than Ubuntu's default Resources app.

Instead of scattering one application across ten anonymous `python3`, `rustc`, `node`, `bwrap`, or `chrome` rows, TaskDetective groups related processes by app identity, desktop metadata, cgroup v2 scopes, and process trees so you can see what is actually consuming hardware and pause or stop the entire group at once.

## Features

- **Related Process Grouping**:
  - Merges split systemd app scopes (for example Google Chrome or Flatpak apps running across multiple scopes) into a single app row with its real desktop name and icon.
  - Splits terminal sessions (`ptyxis`, `gnome-terminal`, `tmux`, etc.) at each launched workload rather than hiding everything under a shell UUID, unwrapping generic runtimes (`python3`, `node`, `cargo`/`rustc`, `java`, `electron`) to show the actual project or script name.
  - Explains **why** processes were grouped right inside the Detective Inspector.
- **Hardware Telemetry Strip**:
  - Live CPU (normalized 0–100% across cores + temperature), Memory + Swap, Disk I/O, and GPU/VRAM (or Linux PSI pressure) with 60-second Cairo sparklines.
  - Click CPU or Memory on the top strip to sort the task list immediately.
  - Staggered Proportional Set Size (PSS via `/proc/<pid>/smaps_rollup` with `statm` RSS fallback) prevents multi-process apps from double-counting shared libraries while keeping sampling overhead low.
- **Actionable Warning Banners**:
  - Detects sustained runaway CPU, single-core busy loops, heavy RAM usage, steady memory growth (possible leaks), process fork storms, zombie/uninterruptible I/O hangs, swap pressure, and high temperatures.
  - Each banner names the offending app in plain English with one-click **Inspect**, **Stop Group**, and **Dismiss** actions.
  - Configurable thresholds (Relaxed / Balanced / Strict presets or custom values).
- **Safe Group Control**:
  - Stop an entire app group (`SIGTERM` top-down so supervisors stop respawning workers), force kill (`SIGKILL`) if stubborn, or pause/resume (`SIGSTOP`/`SIGCONT`) a heavy build without losing work.
  - Uses Linux `pidfd_open` + `/proc/<pid>/stat` start-time verification + `pidfd_send_signal` to prevent PID-reuse races, and protects critical desktop/system processes and TaskDetective's own ancestor chain.

## Build and Run

Requires `gcc`, `make`, `pkg-config`, and GTK 3 development headers (`libgtk-3-dev` on Ubuntu/Debian).

```bash
./run.sh
```

`run.sh` compiles the native binary automatically whenever it is missing or any source/header file has changed, then launches TaskDetective.

### Useful commands

```bash
make test           # Run unit, grouping, anomaly, and live process tests
make asan-test      # Run test suite with AddressSanitizer + UBSan
make install-desktop # Install local .desktop launcher and icon
```

### CLI options

```bash
./run.sh --theme system|light|dark
./run.sh --help
```

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+F` | Focus search filter (name, PID, command line) |
| `Escape` | Clear search filter |
| `Ctrl+I` | Toggle Detective Inspector drawer |
| `Space` | Pause or resume live refresh |
| `F5` | Refresh immediately |
| `Delete` | Stop selected app group (confirmation dialog) |
| `?` | Open Keyboard Shortcuts dialog |
| `Ctrl+Q` | Quit |

## License

MIT License — see [LICENSE](LICENSE).

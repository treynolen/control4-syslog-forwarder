# Control4 Syslog Forwarder

A Control4 DriverWorks driver that forwards the controller's log files to an
external syslog server. Configure it entirely from Composer Pro.

Created by **Trey Nolen w/ Claude Opus** for **Network Solutions Automation**.

## Features

- Tails log files in `/var/log/debug` on the controller (`director.log`,
  `driver_log.log`, or any others) and sends new lines as they are written
- UDP or TCP, RFC 5424 or RFC 3164 (BSD) message format, selectable facility
- Each file gets its own app tag (e.g. `c4-director`, `c4-audio`) so you can
  filter by file on the syslog server
- Severity is guessed from keywords in each line (ERROR, WARN, INFO, DEBUG...)
- Wildcards: `*` forwards every `.log` file, `!name` excludes a file; new log
  files are picked up automatically and rotated copies (`.1`, `.gz`...) are skipped
- **Browse Log Files** / **Remove Log File** dropdowns for picking files
- Minimum severity, include and exclude filters (`|`-separated)
- Handles log rotation and partially written lines
- Buffers up to 5,000 messages while the server is unreachable and reconnects
  automatically (TCP)
- Per-poll read limit so a busy log can't slow Director down
- Never writes to the controller logs itself, so it can't forward its own output
- Controller uptime: the `UPDATE_UPTIME` programming command sets the
  `CONTROLLER_UPTIME` string variable (e.g. "27 days, 23 hours, 20 minutes"),
  plus `UPTIME_SECONDS` and `LAST_BOOT`, then fires an **Uptime Updated** event
  you can hang notifications on

## Requirements

- Control4 OS 3.3.0 or later (uses the `LOGGING` file path alias)
- A syslog server reachable from the controller (rsyslog, syslog-ng, Graylog,
  Synology Log Center, etc.)

## Installation

1. Download `syslog_forwarder.c4z` from the
   [latest release](../../releases/latest), or build it yourself (below).
2. In Composer Pro, go to **Driver → Add or Update Driver or Agent** and
   select the `.c4z` file.
3. Add **Syslog Forwarder** to your project from the **Search** tab.

## Setup

1. Set **Syslog Server** and **Syslog Port** (default 514), then choose
   **Protocol** and **Message Format**.
2. Run the **Send Test Message** action to confirm the server receives it.
3. Run **Refresh Available Log Files**, then pick files from
   **Browse Log Files**, or type them into **Log Files**
   (e.g. `*`, `*, !director.log`, `director.log, audio.log`).
4. Set **Forwarding Enabled** to **Yes** and watch **Status** and **Lines Sent**.

> Release builds of Control4 log `director.log` and `driver_log.log` at
> ERROR level only. To forward more, raise the levels in Composer under
> **Tools → System Diagnostics → Logging**.

## Properties

| Property | Description |
|---|---|
| Forwarding Enabled | Turns forwarding on or off |
| Syslog Server / Syslog Port | Where to send messages |
| Protocol | UDP or TCP |
| Message Format | RFC 5424 or RFC 3164 (BSD) |
| Facility | Syslog facility (default `local0`) |
| Hostname | Hostname sent in each message; blank uses the controller's IP |
| App Name Prefix | Prefix for the per-file app tag (default `c4`) |
| Log Files | Files to forward; supports `*`, `?` and `!exclusions` |
| Files Being Forwarded | Read-only: the files actually being sent |
| Browse Log Files / Remove Log File | Dropdowns to add or remove files |
| Start Position | Send only new lines, or start from the beginning of each file |
| Minimum Severity | Drop lines below this severity |
| Include Filter / Exclude Filter | Text to require or reject, separated by `\|` |
| Poll Interval (ms) | How often files are checked (default 1000) |
| Max KB Per Poll | Read limit per file per poll (default 64) |
| Max Message Length | Longer lines are truncated (default 2048) |
| Status / Lines Sent / Lines Dropped | Read-only status and counters |
| Debug Mode | Driver debug output to the Lua Output window |

## Limitations

- Reads logs only on the controller running the driver (normally the primary).
- Only files directly in `/var/log/debug` are forwarded, not subfolders.
- Over UDP, heavy bursts can be dropped by the network or syslog server;
  use TCP or filters for very busy logs.

## Development

```bash
pip install lupa              # embedded Lua 5.1 used by the test harness
python3 tests/harness.py      # runs the driver against a mocked Control4 API
python3 build.py              # builds dist/syslog_forwarder.c4z
```

The test harness runs `driver.lua` under real Lua 5.1 with the Control4 API
simulated against real files and real UDP/TCP listeners.

When releasing, increase `<version>` in `driver.xml` and `DRIVER_VERSION` in
`driver.lua` so Composer recognizes the update.

## License

[MIT](LICENSE) © 2026 Network Solutions Automation

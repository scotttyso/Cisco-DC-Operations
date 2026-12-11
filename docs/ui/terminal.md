# Terminal

The **Terminal** tab opens sessions on the switches, firewalls, terminal servers and console ports you recorded under
**Inventory**, from the browser. You can type in a live session or run a list of commands on many devices and keep the
output. Return to [Start Here](#doc/index).

Before you use it, fill in [Switches](#doc/inventory-switches), [Firewalls](#doc/inventory-firewalls) and
[Console Servers](#doc/inventory-console-servers), and save logins under [Credentials](#doc/inventory-credentials).

## Choose devices

The table lists every switch, firewall, console server and **console port** (each cabled port of a console server,
named after the device behind it). Use **Search devices** and the **Type** filter, then tick one or more rows.

## Three ways to connect

| Mode | What it does |
| --- | --- |
| **Interactive session** | Opens one terminal tab per selected device and logs in for you with the saved credentials (trying the fallback login if the first is rejected, and entering the enable password if one is saved). You then type as in any SSH client. |
| **Manual login** | Opens the connection but leaves the login to you. For a console port or terminal server you reach the console prompt after the terminal server login; for a switch or firewall you are asked for a one-off username and password that are not saved. Use it when a device needs something the stored logins cannot do. |
| **Run commands** | Type commands (one per line) and press **Run commands**. Every selected device is logged into, the commands are run in order, and the output is saved to one log file per device. |

There is no escape key: closing the tab (**Close session**) or leaving the page ends the session. The session runs on
the WebUI server, which relays it to your browser.

### Console ports and terminal servers

For a console port the WebUI first logs in to the console server, then logs in to the device behind the port with the
device's own credentials. OpenGear: SSH to the console server as `<username>:<port label>`. Cisco terminal server: SSH to
the line's rotary port with the plain username, the equivalent of `ssh -p 3003 <username>@<terminal-server>`. This needs
the rotary configuration shown in [Console Servers](#doc/inventory-console-servers). Selecting a terminal
server itself opens its command line.

With **Telnet** selected on the console server, the same flow runs over Telnet instead of SSH (see
[Console Servers](#doc/inventory-console-servers)); the session notes that the connection is not encrypted.

If the console login fails (no prompt, the line closed, or the line is in use) the session shows **Clear line and
retry**. It asks you first, because clearing disconnects anyone on that port; on confirmation it runs the console
server's clear command (see [Console Servers](#doc/inventory-console-servers)) and tries again. In **Run commands**,
select the failed row and use **Clear line and retry** the same way.

### Older devices

Some terminal servers, switches and firewalls only offer SSH algorithms that current clients refuse (SHA-1 key
exchange such as `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1` or `diffie-hellman-group1-sha1`,
and `ssh-rsa` host keys). The WebUI always tries the modern algorithms first; only when the device offers none of them
does it retry once with these older ones, and the session notes that it did. This applies to every connection the
Terminal makes (switches, firewalls, terminal servers and clearing a line). The weak algorithms are never offered to a
device that supports better, so a device that shows this note should have its SSH configuration updated when possible.

### Fallback logins

Switches, firewalls and console servers can have a fallback login (for example a local account when TACACS is unavailable). If the
first login is rejected, the fallback is tried automatically and the session notes which login was used. See
[Credentials](#doc/inventory-credentials).

## Session settings

| Setting | Meaning |
| --- | --- |
| Start new sessions with logging on | Each new session begins logging immediately. |
| Send a keepalive (!) when a session is idle | After the idle time, sends `!` and a backspace so nothing runs but the device does not log you out. Off by default. |
| Keepalive after idle seconds | The idle time before a keepalive (30 to 3600). |
| Turn paging off before running commands | Sends the right command (for example `terminal length 0`) for the device type before **Run commands**. |
| Devices at once | How many devices **Run commands** works on in parallel. |
| Connection timeout / Per-command timeout | How long to wait to connect, and for each command's prompt. |

## Logging

Every session tab has a **Log this session** checkbox. Tick it to record what you see (for example for a TAC case),
and untick it to stop. **Download log** saves the current log. Logs remove ANSI codes and replace any saved password
with `[REDACTED]`.

## Your files

Logs from sessions and from **Run commands** (in a `run-<date>-<time>` folder) are saved in **your own folder** on the
server, so users working at the same time never see each other's files. The **My Terminal files** table lists the newest first. Type in **Filter files** (a device name, a `run-` folder or a
date) to narrow a long list; tick the header box to select everything shown, or tick rows. Selections are kept while
you change the filter. **Download selected** (several become a zip) and **Delete selected** act on everything ticked. After a run, **View output** shows a device's output and **Export logs
(zip)** downloads the whole run.

## Good to know

- Saved passwords are sent to the device for you but never shown on screen or written to logs.
- Run commands waits for each command's prompt; a command that never returns to a prompt is marked as timed out and the
  device is shown as **WARNING**.
- Sessions end when you close the page. Nothing runs on a device unless you type it or list it.

# Inventory: Console Servers

Console servers let you reach the console of switches and firewalls that have no working network connection.
Two kinds are supported: **OpenGear** console servers and **Cisco terminal servers** (routers with async NIM modules).
Return to [Start Here](#doc/index).

## Cisco terminal server: configure rotary first

A Cisco terminal server (a router with async/NIM lines) must be configured so that each line is reachable over SSH on
its own TCP port. This uses a **rotary group**; without it the WebUI cannot reach the line. For each line:

```
Router(config)# line 0/0/0
Router(config-line)# transport input ssh
Router(config-line)# rotary 1
Router(config-line)# exit
Router(config)# ip ssh port 3003 rotary 1
```

`ip ssh port 3003 rotary 1` makes `ssh -p 3003 <user>@<terminal-server>` land on the line(s) in rotary group 1. The
WebUI makes exactly that connection, so give each line its own rotary group and port (for example line `0/0/1` in
`rotary 2` on port 3004). The `<user>` is the account from the Console servers default in
[Credentials](#doc/inventory-credentials), which must be allowed to log in to the router over SSH.

In the console connection, enter that SSH port (`3003`) as the **Port** and the line (`0/0/0`) as the **Line**. The
line is only used to clear a stuck line; the connection itself uses the port. Clearing uses the console server's own
SSH port (22 unless you changed it) and the clear command `clear line {line}`.

A rotary line accepts one SSH connection at a time and stays busy for a moment after a session closes, so the WebUI
waits a few seconds and retries when a line refuses the connection. A refusal that does not clear means someone else is
on the line (use Clear line, or `clear line 0/0/0` on the router).

## Cisco terminal server over Telnet

If SSH (and rotary) does not work well on the terminal server, set **Protocol** to **Telnet**. The WebUI then uses Telnet
for everything on that console server:

- **Console connections:** the **Port** is the TCP port that reaches the line, for example the reverse-Telnet port
  `2001` (2000 plus the line number) or a rotary Telnet port such as `7001`, and the **Line** is still the line number
  used by Clear line. The WebUI connects straight to that port and logs in to the device behind it with the device's
  credentials. If the line asks for a login on the terminal server first (`login` under the line, for example with AAA
  or local users), tick **Terminal server login**: the WebUI then enters the Console servers credentials (and the
  fallback if the first is rejected) at the terminal server and the device's credentials at the device. **Manual login**
  in the Terminal does the terminal server login for you and leaves the device login to you.
- **The terminal server itself** (selected in the Terminal, and used by Clear line) uses the **Telnet Port** (23) and
  the Console servers credentials. A router needs `transport input telnet` on its vty lines for that.

A line is reachable on its reverse-Telnet port `2000 + <line number>` (see `show line` on the router for the line
numbers), and the line must allow Telnet (`transport input telnet` under the line). Telnet sends the device logins
unencrypted, so use it only on a trusted management network.

To see what a line or terminal server actually sends, run on the WebUI server:

```
python3 terminal.py probe telnet <terminal-server> <port>
python3 terminal.py probe ssh <terminal-server> <port> <username>
```

OpenGear console servers need none of this: the WebUI logs in as `<user>:<port label>` on the console server's SSH
port.

## Console servers

| Column | Meaning |
| --- | --- |
| Name, IP Address, Vendor, Model, Serial Number | Identification. |
| Type | `OpenGear` or `Cisco terminal server`. |
| Protocol | `SSH` (default) or `Telnet`. Choose Telnet only when the terminal server's SSH does not work: Telnet is not encrypted, so the logins are sent in clear text. |
| Terminal server login | Telnet only. Tick it when the terminal server asks for a login every time a line is opened (double authentication). The WebUI enters the Console servers credentials at the terminal server, then the device's own credentials at the device. |
| SSH Port | The SSH port of the console server itself (default 22). |
| Telnet Port | The Telnet port of the console server itself (default 23), used when Protocol is Telnet. |
| Console connections | How many ports have a device recorded. |
| Credentials | A credential set, or `(default)` for the Console servers default in [Credentials](#doc/inventory-credentials). |
| Fallback credentials | A credential set tried if the first login is rejected. |

Each console server also has a **Clear command**, used to free a console port that is stuck after a disconnect. For a
Cisco terminal server it defaults to `clear line {line}` (`{line}` is the connection's Line); leave it empty for OpenGear
unless you have a command that clears a port on your model. When a console login fails, the [Terminal](#doc/terminal)
offers to run it after asking you.

**Add console server**, **Edit**, **Remove** and **Upload spreadsheet** work as on the other inventories. The upload
template has Name, IP Address, Type, Vendor, Model, Serial Number, Protocol, SSH Port, Telnet Port, Terminal Server Login (`yes` or `no`), Credentials, Fallback Credentials and Notes.

## Console connections

Select **one** console server and a **Console connections** table appears below it. Each connection is a **port** and
the **item** cabled to it:

- **Port:** the port label (OpenGear, for example `port01`) or, for a Cisco terminal server, the **SSH port** from the
  rotary configuration above (for example `3003`). A port can be used once per console server.
- **Line** (Cisco only): the line number, for example `0/0/0`. Only needed for clearing a stuck line.
- **Item type and item:** pick a **Switch** or **Firewall** from the inventory, or **Other** and type a name (for example a
  UPS or a server).

**Add connection**, **Edit** and **Remove** manage single rows. **Upload** takes a spreadsheet with the columns Console
Server, Port, Line, Item Type (`switch`, `firewall` or `other`), Item and Notes; items must already exist in the switch or
firewall inventory unless the type is `other`.

Removing a console server also removes its connections. Removing a switch or firewall keeps its connections, showing the
last known name.

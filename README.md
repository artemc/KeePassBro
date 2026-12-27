# KeePassBro

Secret broker for AI agents, backed by a KeePass (`.kdbx`) database.

![One request from Claude in the terminal, in a notification and a window on a Mac, and on a phone](docs/keepassbro.webp)

## Problem

AI coding agents need API keys and passwords to run commands. Pasting secrets
into the chat or leaving them in files exposes them to the model, its logs and
its context.

## Solution

The agent asks for a secret; the owner allows the request in their own
terminal. The secret is injected into the environment of the launched command
only, and never shows up in the agent's output.

You start the broker, unlock the database and choose a PIN. An agent asks, you
decide, the command runs. Or [connect a phone](#allow-on-a-phone) or
[a Mac](#allow-on-a-mac): the request comes to the terminal and to every device
at once, and you allow it with your fingerprint instead of the PIN.

## How it works

- `keepassbro agent` runs in the owner's terminal, unlocks the KeePass database,
  asks the owner to choose a PIN for this run and listens on a Unix
  socket.
- `keepassbro run` (called by the agent) sends the command, the reason and the
  requested entries; the broker shows a confirmation prompt.
- The owner presses `n` to deny, `y` to allow once, or `h` to allow the same
  command for an hour; no Enter is needed. `y` and `h` then ask for the PIN on a
  line that names the choice. The key is shown as typed, the PIN is
  not. A key in another keyboard layout is refused with a hint, and a PIN typed
  in non-Latin letters is not counted as a wrong one.
- Each question rings the terminal bell. The terminal decides what that does: a
  sound, a system notification or nothing, and the sound itself is chosen in its
  settings. This also works over SSH. A command allowed for an hour runs
  without a bell.
- While a question waits, the window or tab title blinks between `[?] KeePassBro`
  and `[ ] KeePassBro`. Otherwise it is `KeePassBro`, and the previous title comes
  back when the broker stops.
- The first line of the question says who asks and from where:
  `Claude [project/branch] wants to fetch recent Stripe charges`. Outside Git it
  shows the directory. This is a hint, not a check: a program running as you can
  fake it. The words after `wants to` are the reason that the agent gives with
  `--why`.
- Below it is only what the decision needs: the command and the secret.
  Anything unusual is added in color: `RUNS AS ROOT`, a script that changed since it was last allowed, a program the agent can replace, variables
  passed with `--env` (except your own `HOME`).
- `v` shows the rest and asks again; it needs no PIN: the parent process, the
  directory, the program, all variables and, if the command runs a script file,
  its path, size, hash, age and text (up to 400 rows). When the code is not in a file that
  the broker can identify (`sh -c`, `python3 -m`), or the interpreter may load
  more code (a virtual environment, `perl -M`, `HOME` passed to Python without
  `-s`), `h` is not offered.
- Once allowed, the broker runs the command with secrets in its environment and
  masks secret values in its output as `[hidden:NAME]`, where `NAME` is the
  variable of the secret.
- Every decision and every `keepassbro ls` is written to an audit log
  (`~/.local/state/keepassbro/log.jsonl`).

## Threat model

keepassbro keeps secrets out of the agent's context: out of the chat, the model
provider's servers, agent logs and plaintext files. Secrets live only in the
encrypted KeePass database and in the memory of the broker and the allowed
command.

It does not protect against a malicious or compromised agent:

- An allowed command has the secret. It can send it anywhere, write it to a
  file, or print it in a changed form (reversed, split) that masking does not
  catch. Read the command before allowing it.
- Masking is best effort: exact values of 4+ characters, and base64, hex, URL
  and JSON forms of values of 8+ characters. Other forms, for example a reversed
  value, `hexdump -C` or `od` with addresses, are not recognized.
- An `h` grant allows the same command for an hour without asking. It is bound
  to the content of the script file, so a changed script is asked again, but not
  to the files that the script loads itself or that the interpreter takes from
  the script's directory (Python loads `traceback.py` from there on an error),
  not to a script behind a wrapper such as `sudo`, `env` or `timeout`, and not
  to a file read by any other program (`tool -f file`).
- Processes that a command leaves running are stopped when it ends, and commands
  are stopped when the broker stops. They are found by a variable in their
  environment, so some stay: one that cleared its environment, runs through
  `sudo` or forbids reading its memory (`ssh-agent`), and a chain of processes
  that fork and exit at once.
- The script is checked again right before the start; a change in the instant
  between that check and the start is not noticed.
- Any process of the same Unix user can send requests. Allowing one needs the
  PIN or the phone, so typing into the owner's terminal (`tmux send-keys` and the like) is
  not enough. If the system allows ptrace, such a process may also read the
  broker's memory.
- A compromised owner account or machine (keylogger, root) is out of scope.

### What the phone does not stop

A process of the same user cannot answer for the phone: it has no fingerprint,
and a signature counts for one question and one choice. But the phone signs a
number, not the text on its screen. A process that can change the page can show
one command and have you allow another:

- as root, by changing the proxy or taking its certificate key;
- while the broker is not running, by listening on its port;
- through another page at the same address that it can write to.

It can also delete the saved phone; the broker then asks for a new PIN at the
start. If a phone is connected and you are asked for a PIN, stop.

### What the PIN does not stop

The PIN protects against an answer inserted into the owner's terminal. It does
not protect against a process of the same Unix user that sets out to steal the
PIN. Such a process can:

- read what you type: turn echo back on with `stty -F /dev/pts/N`, read
  `/dev/pts/N` itself, or make tmux report every key with `tmux bind-key -n`.
  None of this needs ptrace, so `kernel.yama.ptrace_scope` does not help;
- trace the terminal program with ptrace, or replace the `keepassbro.pyz` file;
- type `q` to stop the broker and show a fake master password prompt in its
  place. If the broker has stopped and you did not stop it, do not type a
  password into that terminal: open a new one;
- press keys in the owner's place. A choice can only be lowered: `h` is refused
  after `y`, and `y` or `n` on the PIN line replaces an `h` that you did not
  press. Before you type the PIN, read what it allows, `allow once` or `allow for 1 HOUR`, and
  check the outcome line after it; `r` revokes hour grants;
- end your question by typing `n`, so that its next request takes the place on
  the screen. A question shown within 3 seconds of the previous one says that it
  is new and ignores typing for 1.5 seconds. Before you press Enter, check the
  request number and the command;
- guess: up to 8 wrong PINs are possible between two correct ones. Choose a
  PIN longer than 4 digits, better with letters;
- lock the broker by typing wrong PINs. This only blocks requests.

Closing these needs the broker to run as a separate Unix user, in a terminal the
agent does not control.

## Install

Requires Linux, Python 3.10 or later and `pykeepass` (Debian: `sudo apt install
python3-pykeepass`).

Download `keepassbro.pyz` from Releases, or build it from source:

```sh
make build        # -> dist/keepassbro.pyz
make test
```

## Usage

Owner, in a separate terminal:

```sh
keepassbro agent --db ~/secrets.kdbx
```

The broker asks for the master password, then twice for a new PIN: 4-32
printable ASCII characters without spaces. The PIN is kept only in memory, as a
salted hash. After three wrong PINs a request is denied. Nine wrong PINs
with no correct PIN between them (three such requests in a row) lock the broker,
hour grants included. Type `u` and the master password to unlock; `?` lists the
other commands. The database is read once, at startup: `u` takes the password
that was valid then, and later changes to the file need a restart.

### Allow on a phone

With a phone connected there is no PIN: each request sends a notification, you
open it, read the command and allow it with your fingerprint or face. The
terminal shows the same question and can only deny. The first answer counts.

You need a domain name with an HTTPS certificate whose proxy passes requests to
the broker, for example nginx on the same machine:

```nginx
server {
    listen 443 ssl;
    server_name keys.example.com;
    ssl_certificate     /etc/nginx/certs/keys.pem;
    ssl_certificate_key /etc/nginx/certs/keys.key;
    location / { proxy_pass http://127.0.0.1:8377; }
}
```

The address does not have to be open to the internet; the phone must reach it,
for example at home or over a VPN. Notifications arrive without that. Best give
the page a name of its own: other pages at the same address could change what
it shows.

Connect the phone once:

```sh
sudo apt install python3-fido2 python3-http-ece python3-py-vapid
keepassbro agent --db ~/secrets.kdbx --phone https://keys.example.com/
```

Open the address on the phone and press `Connect this phone`. If the terminal
shows the same code as the phone, type the master password. From then on start
the broker as usual, without `--phone`. `--phone-port` changes the local port
8377.

More devices, up to 5, can be connected while the broker runs, for example a
Mac with Touch ID: type `a` in its terminal and open the same address on the new
device. Each request goes to all of them and the first answer counts. `d` lists
the devices and disconnects one.

The notification has two buttons. `Deny` answers at once; `Allow once` opens the
request and asks for the fingerprint right away.

If a device is lost, disconnect it with `d`. If it was the only one, start the
broker with `--pin`, or with `--phone` again: that forgets all devices and
connects a new one.

What passes where:

- The notification goes through the push service of the browser (Google for
  Chrome on Android). It is encrypted for the phone. It says which project
  asks and the reason, not the secret or the command; the phone may show it on
  the lock screen.
- The command, the names of the secrets and the answer pass only between the
  phone and the broker. Secret values are never sent to the phone.
- The key that signs the answer stays in the device. The broker keeps its public
  half in `~/.local/state/keepassbro/phone.json`, encrypted with the master
  password, so that an agent cannot connect a device of its own.

### Allow on a Mac

You need Chrome and Touch ID, and a broker set up as [for a phone](#allow-on-a-phone).

1. Open the address in Chrome and install the page as an app: the menu, `Cast,
   save and share`, `Install page as app`.
2. Type `a` in the terminal of the broker. In the window of the app, not in a
   tab, press `Connect this Mac`, compare the codes and type the master password.
3. Minimize the window and leave it open. To have it after a restart, add the
   app to `System Settings`, `General`, `Login Items`.

Each request opens in a small window that closes itself after your answer. The
buttons of the notification are under `More`, shown when you point at it.

### Problems with notifications and fingerprints

Seen with Chrome 159 on a Mac. After an update restart the broker, then open the
page once on each device so that it takes the new version.

| What you see | Why | What to do |
| ------------ | --- | ---------- |
| Mac: no notification at all | macOS blocks it | In `System Settings`, `Notifications`, allow `Google Chrome` and, if listed, `KeePassBro`. Turn off Focus. While the screen is shared or mirrored macOS may hide notifications |
| Mac: the notification comes only when you open KeePassBro | its window was closed. Seen with the Chrome flag below on; without it notifications came with the window closed too | Minimize the window instead of closing it |
| Mac: a QR code or `No passkeys available` instead of Touch ID | the key was made in a tab. Chrome cannot use keys from iCloud Keychain in the window of an installed app | Disconnect the Mac with `d`, then connect it again from the window of the app |
| Mac: the notification has the icon of Chrome | Chrome gives installed apps their own icon only when a flag is on; it was off in our Chrome 159 | Set `chrome://flags/#enable-mac-pwas-notification-attribution` to `Enabled`, quit Chrome with Cmd+Q, start it and allow notifications for `KeePassBro` when macOS asks |
| Mac: the notification says only `Notification` | macOS hides the text | `System Settings`, `Notifications`, `Show previews`: `Always` |
| Mac: the notification disappears too soon | the style is `Temporary` | Choose `Persistent` for `KeePassBro` in the same settings (needs the flag above) |
| Mac: a click on the notification does nothing | versions before 0.7.0 asked Chrome to keep it on the screen, and then clicks were lost | Update, and remove old notifications from Notification Center |
| `Cannot reach KeePassBro` | the broker is stopped, or the device is not at home or on the VPN | Start the broker, check the network. The terminal can still deny |

### Commands of the agent

```sh
keepassbro ls
keepassbro run --why "fetch recent Stripe charges" -e STRIPE_KEY=stripe/secret-key/password -- ./stripe-charges.sh
```

`-e NAME=entry/path/field` maps a KeePass entry field to an environment
variable. The command waits for the owner's answer: up to 120 seconds for each
question, those before it in the queue included, and again after each of up to
three `v` views.

### Exit codes

`keepassbro run` exits with the exit code of the launched command, or 128 plus
the number if a signal ended it. Its own codes come with an explanation on
stderr:

| Code | Meaning | What the agent should do |
| ---- | ------- | ------------------------ |
| 2 | wrong arguments, limits or secret reference | correct the request |
| 69 | the broker is not running or is stopping | ask the owner to start it |
| 1 | the output could not be written | |
| 70 | internal error, or the connection was lost because the broker stopped | check whether the command ran |
| 75 | not run: no answer in time, too many requests, a file changed after it was allowed, or the hour grant ended | may ask again |
| 77 | the owner denied it, or the broker is locked | do not repeat |
| 124 | the command ran longer than `--timeout` | |
| 126 | with `--root`: the command could not be started | |
| 127 | the command was not found | |
| 130 | interrupted while waiting | the command may still run |

A command can use the same codes itself; then keepassbro explains nothing on
stderr.

### References in a `.env` file

A project can keep references, not values, in its `.env`:

```sh
STRIPE_KEY=keepassbro://stripe/secret-key/password
PORT=1433
```

```sh
keepassbro run --why "run the smoke test" --env-file .env --env PORT -- ./smoke.sh
```

Everything after `keepassbro://` is the entry path and the field, as printed by
`keepassbro ls`. Put the value in quotes if it has ` #`. A file without any
reference is refused. The other variables of the file are not passed, only named
on stderr; `--env NAME` passes one, and the owner sees its value. The owner sees
every secret of the file in the question, and the limit of 8 secrets applies.

### Secrets that are always asked

Give a KeePass entry the tag `keepassbro-once`, and `h` is not offered for any
command that uses it. The broker reads tags at startup and prints how many
entries have this one.

### Hiding secrets outside `keepassbro run`

An allowed command can write a secret to a file or a log, and the agent may
read it there later. If the broker is started with `keepassbro agent --db FILE
--scrub`, `keepassbro scrub` copies stdin to stdout and hides the secrets that
this broker has given to commands. On any problem it writes nothing and its exit
code is not 0.

For Claude Code there is a hook that does this for every tool result. In
`settings.json`:

```json
{
  "hooks": {
    "PostToolUse": [
      {"hooks": [{"type": "command", "command": "keepassbro scrub --claude-hook", "timeout": 30}]}
    ],
    "PostToolUseFailure": [
      {"hooks": [{"type": "command", "command": "keepassbro scrub --claude-hook", "timeout": 30}]}
    ]
  }
}
```

What it does not do:

- Claude Code does not let a hook change the output of a failed command. The
  agent sees the secret; both the broker and Claude Code tell you to change it.
- It knows only secrets given out since the broker started, and not `username`
  and `url` fields or values under 12 characters.
- Without a running broker the hook lets results through unchanged and silently.
  A text over 700 KiB is not checked; Claude Code shows a warning, except for
  a single base64 string, such as an image. JSON numbers are not checked.
- With `--scrub`, any process of the same user can test guesses of the secrets
  given out, without a question to you. A random key cannot be guessed; a
  dictionary password of 12 or more characters can. A hit is written to the log,
  and the first one for each secret is shown in the broker's terminal. This is
  why `--scrub` is off by default.

### Environment of the command

The command does not get the agent's environment. It gets a fixed `PATH` of
system directories, `HOME=/nonexistent`, its own `TMPDIR`, which is removed
afterwards, `KEEPASSBRO_RUN_ID`, and `USER`, `LOGNAME`, `LANG`, `LC_*` and `TZ`
of the broker. `--env NAME` passes one more variable of the agent, and the owner
sees its value in the question. A command that needs files from `~`, such as SSH
keys, needs `--env HOME`:

```sh
keepassbro run --why "check power state" --env HOME -e TOKEN=router/api/password -- python3 -s power.py status
```

Names that make programs load other code or trust other servers (`LD_*`,
`PYTHON*`, `GIT_*`, `*_PROXY` and others) are refused; the full list is in
`keepassbro/protocol.py`.

### Commands as root

`--root` runs the command as root through `sudo -n`, so the owner allows each
administrative step instead of giving the agent `sudo` without a password. `-e`
and `--env-file` are optional then:

```sh
keepassbro run --root --why "reload after the config change" -- systemctl reload nginx
```

The question says `RUNS AS ROOT` in red, and `h` is never offered. The command
gets `HOME=/root` and no `TMPDIR`. It runs in its own systemd scope: when it
ends, everything still in the scope is stopped, so start a service with
`systemctl`, not with `&`. This needs `sudo` without a password for the user of
the broker, and systemd with cgroup v2. The script and the program are compared
with what you allowed right before the start, but not after that: a process of
the same user that waits for this moment can replace the script reliably. If
sudo is set to record input (`log_input`), it records the secrets. As long as
the agent runs as that same user, it can also call `sudo` itself: `--root` alone
is not a protection.

### Limits

The owner has to be able to read the whole question, so a request is refused
with an explanation above 1000 characters or 15 lines of command, 200 characters
of reason, 200 characters of a secret reference, 64 of a variable name, 8
secrets, or 8 `--env` variables with 500 characters of values. Put a longer
command into a script file. At most 20 requests wait at a time. A command may
run for 600 seconds and return 1 MiB on each output stream.

## License

MIT

The background in the picture is a
[photo by Paul Earle](https://unsplash.com/photos/mountains-cover-by-fogs-wVjd0eWNqI8)
on [Unsplash](https://unsplash.com/license).

# Reference

[README](../README.md)

## How it works

- `keepassbro agent` runs in the owner's terminal (or [as a service](devices.md#the-service)
  without one), unlocks the KeePass database,
  asks the owner to choose a PIN for this run and listens on a Unix
  socket.
- `keepassbro run` (called by the agent) sends the command, the reason and the
  requested entries; the broker shows a confirmation prompt.
- The owner presses `n` to deny, `y` to allow once, or `m` to allow the same
  command for 15 minutes; no Enter is needed. `y` and `m` then ask for the PIN on a
  line that names the choice. The key is shown as typed, the PIN is
  not. A key in another keyboard layout is refused with a hint, and a PIN typed
  in non-Latin letters is not counted as a wrong one.
- Each question rings the terminal bell. The terminal decides what that does: a
  sound, a system notification or nothing, and the sound itself is chosen in its
  settings. This also works over SSH. A command allowed for 15 minutes runs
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
  `-s`), `m` is not offered.
- Once allowed, the broker runs the command with secrets in its environment and
  masks secret values in its output as `[hidden:NAME]`, where `NAME` is the
  variable of the secret.
- Every decision and every `keepassbro ls` is written to an audit log
  (`~/.local/state/keepassbro/log.jsonl`).

## In a terminal

```sh
keepassbro agent --db ~/secrets.kdbx
```

The broker asks for the master password, then twice for a new PIN: 4-32
printable ASCII characters without spaces. The PIN is kept only in memory, as a
salted hash. After three wrong PINs a request is denied. Nine wrong PINs
with no correct PIN between them (three such requests in a row) lock the broker,
15-minute grants included. Type `u` and the master password to unlock; `?` lists the
other commands. The database is read once, at startup: `u` takes the password
that was valid then, and later changes to the file need a restart.

## Commands of the agent

```sh
keepassbro ls
keepassbro run --why "fetch recent Stripe charges" -e STRIPE_KEY=stripe/secret-key/password -- ./stripe-charges.sh
```

`-e NAME=entry/path/field` maps a KeePass entry field to an environment
variable. The command waits for the owner's answer: up to 120 seconds for each
question, those before it in the queue included, and again after each of up to
three `v` views.

## Exit codes

`keepassbro run` exits with the exit code of the launched command, or 128 plus
the number if a signal ended it. Its own codes come with an explanation on
stderr:

| Code | Meaning | What the agent should do |
| ---- | ------- | ------------------------ |
| 2 | wrong arguments, limits or secret reference | correct the request |
| 69 | the broker is not running or is stopping | ask the owner to start it |
| 1 | the output could not be written | |
| 70 | internal error, or the connection was lost because the broker stopped | check whether the command ran |
| 75 | not run: the database is locked, no device to ask on, no answer in time, too many requests, a file changed after it was allowed, or the 15-minute grant ended | may ask again |
| 77 | the owner denied it, or the broker is locked | do not repeat |
| 124 | the command ran longer than `--timeout` | |
| 126 | with `--root`: the command could not be started | |
| 127 | the command was not found | |
| 130 | interrupted while waiting | the command may still run |

A command can use the same codes itself; then keepassbro explains nothing on
stderr.

## References in a `.env` file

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

## Secrets that are always asked

Give a KeePass entry the tag `keepassbro-once`, and `m` is not offered for any
command that uses it. The broker reads tags at startup and prints how many
entries have this one.

## Hiding secrets outside `keepassbro run`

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

## Environment of the command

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

## Commands as root

`--root` runs the command as root through `sudo -n`, so the owner allows each
administrative step instead of giving the agent `sudo` without a password. `-e`
and `--env-file` are optional then:

```sh
keepassbro run --root --why "reload after the config change" -- systemctl reload nginx
```

The question says `RUNS AS ROOT` in red, and `m` is never offered. The command
gets `HOME=/root` and no `TMPDIR`. It runs in its own systemd scope: when it
ends, everything still in the scope is stopped, so start a service with
`systemctl`, not with `&`. This needs `sudo` without a password for the user of
the broker, and systemd with cgroup v2. The script and the program are compared
with what you allowed right before the start, but not after that: a process of
the same user that waits for this moment can replace the script reliably. If
sudo is set to record input (`log_input`), it records the secrets. As long as
the agent runs as that same user, it can also call `sudo` itself: `--root` alone
is not a protection.

## Limits

The owner has to be able to read the whole question, so a request is refused
with an explanation above 1000 characters or 15 lines of command, 200 characters
of reason, 200 characters of a secret reference, 64 of a variable name, 8
secrets, or 8 `--env` variables with 500 characters of values. Put a longer
command into a script file. At most 20 requests wait at a time. A command may
run for 600 seconds and return 1 MiB on each output stream.

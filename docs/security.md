# Security

[README](../README.md)

Found a hole? Please
[report it privately](https://github.com/artemc/KeePassBro/security/advisories/new),
not in a public issue.

## What it protects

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
- An `m` grant allows the same command for 15 minutes without asking. It is bound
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
- `keepassbro ls` lists the names of the entries and fields without asking you; each
  call is written to the log.
- Any process of the same Unix user can send requests. Allowing one needs the
  PIN or the phone, so typing into the owner's terminal (`tmux send-keys` and the like) is
  not enough. If the system allows ptrace, such a process may also read the
  broker's memory.
- A compromised owner account or machine (keylogger, root) is out of scope.

## What the phone does not stop

A process of the same user cannot answer for the phone: it has no fingerprint,
and a signature counts for one question and one choice. But the phone signs a
number, not the text on its screen. A process that can change the page can show
one command and have you allow another:

- as root, by changing the proxy or taking its certificate key;
- while the broker is not running, by listening on its port;
- through another page at the same address that it can write to.

It can also delete the saved phone; the broker then asks for a new PIN at the
start. If a phone is connected and you are asked for a PIN, stop.

## What the PIN does not stop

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
- press keys in the owner's place. A choice can only be lowered: `m` is refused
  after `y`, and `y` or `n` on the PIN line replaces an `m` that you did not
  press. Before you type the PIN, read what it allows, `allow once` or `allow for 15 MIN`, and
  check the outcome line after it; `r` revokes 15-minute grants;
- end your question by typing `n`, so that its next request takes the place on
  the screen. A question shown within 3 seconds of the previous one says that it
  is new and ignores typing for 1.5 seconds. Before you press Enter, check the
  request number and the command;
- guess: up to 8 wrong PINs are possible between two correct ones. Choose a
  PIN longer than 4 digits, better with letters;
- lock the broker by typing wrong PINs. This only blocks requests.

Closing these needs the broker to run as a separate Unix user, in a terminal the
agent does not control.

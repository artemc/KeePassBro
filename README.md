# <img src="docs/icon.png" width="40" align="top" alt=""> KeePassBro

**Let AI agents use your passwords, API keys and other secrets without pasting them into the chat.**

The agent asks. You see who wants to do what, and allow it with a fingerprint or a
PIN. The secret goes from your KeePass database to that one command.

Runs on Linux, with any agent that can run shell commands. In a terminal
a PIN is enough. To answer on a phone or a Mac you also need
[a domain name with HTTPS](docs/devices.md); it does not have to be open to the internet.

<p><picture>
  <source media="(max-width: 600px)" srcset="docs/keepassbro-narrow.webp">
  <img src="docs/keepassbro.webp" alt="1. An agent needs a password or a key. 2. You get a notification with its name. 3. You allow it with Touch ID. 4. The agent uses the key, but never sees it">
</picture></p>

<p><picture>
  <source media="(max-width: 600px)" srcset="docs/phone-narrow.webp">
  <img src="docs/phone.webp" alt="A request for a database password on a phone: allow it from the notification with a fingerprint or deny it; tap the notification to see all the details">
</picture></p>

## Quick start

<p><picture>
  <source media="(max-width: 600px)" srcset="docs/terminals-narrow.webp">
  <img src="docs/terminals.webp" alt="Without a phone you allow with a PIN in the terminal. As a daemon it needs no open terminal and is unlocked once per restart">
</picture></p>

You need Python 3.10 or later and a `.kdbx` database that opens with a password,
without a key file. For a first try make one in KeePassXC with an entry `demo` and
any password of 8 or more characters, and save it as `~/secrets.kdbx`.

**1. Install** (Debian, Ubuntu)

```sh
sudo apt install python3-pykeepass curl
sudo curl -fLo /usr/local/bin/keepassbro https://github.com/artemc/KeePassBro/releases/latest/download/keepassbro.pyz
sudo chmod 755 /usr/local/bin/keepassbro
```

**2. Start it in your own terminal**, type the master password and choose a PIN

```sh
keepassbro agent --db ~/secrets.kdbx
```

**3. Ask from another terminal**

```sh
keepassbro run --why "try KeePassBro" -e DEMO=demo/password -- printenv DEMO
```

Press `y` in the first terminal and type the PIN. The command got the real password,
and this is what comes back:

```
[hidden:DEMO]
```

**4. Tell your agent.** Add to `AGENTS.md` or `CLAUDE.md`:

```
Never ask for secrets in the chat. `keepassbro ls` lists their names.
To use one, run:
keepassbro run --why "<verb and purpose>" -e NAME=entry/path/field -- command
If I deny a request, do not repeat it.
```

## Phone, Mac and no open terminal

The service starts with the computer. You type the master password once after a
restart, and answer with a fingerprint. First stop the one in the terminal: `q`, Enter.

```sh
sudo apt install python3-fido2 python3-http-ece python3-py-vapid
keepassbro daemon --install ~/secrets.kdbx
```

It asks for the password and the address of the page for your device.
The page needs a domain name with HTTPS, because browsers allow fingerprints and
notifications only there: [how to set it up](docs/devices.md).

## Why not a `.env` file?

An agent can read a `.env` file at any time, and you will not know. Here the secrets
stay in an encrypted database, a command gets one only after you allow it, and every
answer is written to a log. If you do use `.env`, it can hold
[names instead of values](docs/reference.md#references-in-a-env-file).

## What it does not protect against

- An allowed command has the secret and can send it anywhere. Read the command first.
- Hiding secrets in the output is best effort: a changed form can get through.
- An agent with `sudo` without a password can read the memory of the broker.

[All limits](docs/security.md)

## More

- [Phone, Mac and the service](docs/devices.md)
- [Reference](docs/reference.md): `.env` files, commands as root, exit codes, limits,
  hiding secrets in the output of other tools
- Build from source: `make build` gives `dist/keepassbro.pyz`, `make test` runs the tests

## License

MIT

The background in the picture is a
[photo by Paul Earle](https://unsplash.com/photos/mountains-cover-by-fogs-wVjd0eWNqI8)
on [Unsplash](https://unsplash.com/license).
The fingerprint is from [Material Icons](https://github.com/google/material-design-icons), Apache 2.0.

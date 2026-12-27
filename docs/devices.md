# Phone, Mac and the service

[README](../README.md)

## Allow on a phone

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

With the service, `keepassbro devices` connects a phone (`--port` if the proxy
uses another port than 8377). With the broker in a terminal, connect it once:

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
request and asks for the fingerprint right away. For a command as root, or with
something unusual, there is no `Allow once` there: open the request first.

If a device is lost, disconnect it with `d`. If it was the only one, start the
broker with `--pin`, or with `--phone` again: that forgets all devices and
connects a new one.

What passes where:

- The notification goes through the push service of the browser (Google for
  Chrome on Android). It is encrypted for the phone. It names the
  secret (never its value), the project and the reason; as root without a secret,
  the command. The phone may show this on the lock screen.
- The command, the names of the secrets and the answer pass only between the
  phone and the broker. Secret values are never sent to the phone.
- The key that signs the answer stays in the device. The broker keeps its public
  half in `~/.local/state/keepassbro/phone.json`, encrypted with the master
  password, so that an agent cannot connect a device of its own.

## Allow on a Mac

You need Chrome and Touch ID, and a broker set up as [for a phone](#allow-on-a-phone).

1. Open the address in Chrome and install the page as an app: the menu, `Cast,
   save and share`, `Install page as app`.
2. Run `keepassbro devices` and choose `c`, or type `a` if the broker runs in a
   terminal. In the window of the app, not in a
   tab, press `Connect this Mac`, compare the codes and type the master password.
3. Minimize the window and leave it open. To have it after a restart, add the
   app to `System Settings`, `General`, `Login Items`.

Each request opens in a small window that closes itself after your answer. The
buttons of the notification are under `More`, shown when you point at it.

## The service

The service starts with the computer and has no terminal: questions come only to
your devices. After a restart the database is locked, and the first request of an
agent sends a notification that says so. Open any terminal, for example over SSH:

```
$ keepassbro unlock
Database: ~/secrets.kdbx
Master password:
✓ Unlocked until the computer restarts. You can close this terminal.
```

The agent waits two minutes for this, and then you get its question as usual.
If you come later, it is told to try again.

| Command | What it does |
| ------- | ------------ |
| `keepassbro unlock [PATH]` | opens the database; the path is needed only the first time |
| `keepassbro daemon --install [PATH]` | starts the service, now and with the computer, and opens the database |
| `keepassbro lock` | closes it now, stops running commands and ends the 15-minute permissions |
| `keepassbro status` | locked or not, the database, the devices |
| `keepassbro devices` | connects or disconnects a phone or a Mac |
| `keepassbro daemon --uninstall` | stops the service and removes it |

- The master password and the database are only in the memory of the service.
  `lock` ends the process that holds them.
- If the notification says that KeePassBro restarted but the computer did not,
  and it was not you, do not type the password: an agent can stop the service.
- A changed database file is read again by itself if the password is the same.
- While locked, the service must know whom to notify, so the push addresses, the
  key that sends notifications and the path of the database are stored
  unencrypted in `~/.local/state/keepassbro/`, readable only by you. Another
  program of yours could send you a false notification with them, but not
  answer a question.
- If the only phone is lost: `keepassbro daemon --uninstall`, then
  `keepassbro agent --db FILE --phone ADDRESS` forgets all devices and connects a
  new one. After that install the service again.
- `keepassbro scrub` does not work with the service yet.

## Problems with notifications and fingerprints

Seen with Chrome 159 on a Mac. After an update restart the broker, then open the
page once on each device so that it takes the new version.

| What you see | Why | What to do |
| ------------ | --- | ---------- |
| Mac: no notification at all | macOS blocks it | In `System Settings`, `Notifications`, allow `Google Chrome` and, if listed, `KeePassBro`. Turn off Focus. While the screen is shared or mirrored macOS may hide notifications |
| Mac: the notification comes only when you open KeePassBro | its window was closed. Seen with the Chrome flag below on; without it notifications came with the window closed too | Minimize the window instead of closing it |
| Mac: a QR code or `No passkeys available` instead of Touch ID | the key was made in a tab. Chrome cannot use keys from iCloud Keychain in the window of an installed app | Disconnect the Mac (`keepassbro devices`, or `d` in the terminal of the broker), then connect it again from the window of the app |
| Mac: the notification has the icon of Chrome | Chrome gives installed apps their own icon only when a flag is on; it was off in our Chrome 159 | Set `chrome://flags/#enable-mac-pwas-notification-attribution` to `Enabled`, quit Chrome with Cmd+Q, start it and allow notifications for `KeePassBro` when macOS asks |
| Mac: the notification says only `Notification` | macOS hides the text | `System Settings`, `Notifications`, `Show previews`: `Always` |
| Mac: the notification disappears too soon | the style is `Temporary` | Choose `Persistent` for `KeePassBro` in the same settings (needs the flag above) |
| Mac: a click on the notification does nothing | versions before 0.7.0 asked Chrome to keep it on the screen, and then clicks were lost | Update, and remove old notifications from Notification Center |
| `Cannot reach KeePassBro` | the broker is stopped, or the device is not at home or on the VPN | Start the broker, check the network. If it runs in a terminal, you can still deny there |

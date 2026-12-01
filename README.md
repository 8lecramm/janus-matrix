# janus

A terminal Matrix client in the style of irssi/WeeChat, written in C++17 with
ncurses. It works in any terminal, including the Linux text console and SSH
sessions, and needs no graphical environment. End-to-end encryption is
supported, including verification and key recovery.

```
 Secret Lab                                                       2 users [E2EE]
 Rooms (2)      │                                              │ Members (2)
 0 status       │08:35      -- │ alice enabled end-to-end      │ ✓alice
 1 Secret Lab   │              │ encryption                    │  bob
 2 Interop    3 │08:36     --> │ bob (@bob:localhost) joined   │
                │08:36   alice │ Hello Bob, this is encrypted  │
                │08:36     bob │ Hi Alice! Got it.             │
                │09:01     bob │ ↳ alice: Hello Bob…           │
                │              │ sounds good (edited)          │
                │              │ [👍 1]                        │
[09:02] [alice] [1:Secret Lab] [Act: 2]                             [connected]
[Secret Lab] _
```

## Features

* IRC-style layout: room list, chat, member list, status bar and input line.
  Tab switches between panes, and there are keyboard shortcuts for everything.
* Colors: each nick gets a stable color, mentions are highlighted and joins and
  parts are colored. The client uses 256 colors if the terminal has them, falls
  back to 8 colors, and works without colors (`NO_COLOR` is respected).
* Messages, emotes, notices, replies, edits, reactions and deletions. Older
  history loads when you scroll up.
* **Threads**: thread replies are kept out of the room and summarised under
  the message that started the thread (`» 3 replies in thread`). An open
  thread replaces the chat pane until you close it. `/threads` lists all
  threads of a room.
* **Links and attachments**: `o` opens a link in your browser, or offers a
  choice if a message has several. `matrix.to` links to rooms switch to the
  room or offer to join it. Text files open in a built-in viewer with search;
  other attachments are saved to your download directory and opened.
  Encrypted attachments are decrypted and their hash is checked.
* Typing notifications, read markers, unread and highlight counters, and an
  activity list in the status bar.
* Invites, direct messages (`/msg`), and room management commands (topic,
  kick, ban, op, …).
* **End-to-end encryption** (Olm/Megolm), compatible with Element and other
  clients:
  * device tracking, key sharing, key re-requests and Olm session repair
  * **cross-signing**: your sessions and other users can be verified
  * **interactive emoji (SAS) verification**, with your own devices or with
    other users, over to-device messages or in a room
  * **secret storage (SSSS)**: unlock with a recovery key or passphrase
    (`/recovery`)
  * **server-side key backup**: keys are restored automatically and new keys
    are uploaded
  * after you verify with another of your devices, it sends this one the
    cross-signing and backup keys
  * `/bootstrap` sets up cross-signing, secret storage and key backup for a
    new account and prints your recovery key
  * Element-compatible key export and import (`/keys export|import`)
* Logs in with a password or with single sign-on (SSO). SSO works over SSH
  too: you paste the redirect URL into the terminal.
* Multiple accounts through profiles (`-p work`).

Audio and video calls are not supported.

## Building

Dependencies: a C++17 compiler, CMake ≥ 3.16, pkg-config, ncursesw, libcurl,
libolm (≥ 3.2), sqlite3, OpenSSL (libcrypto) and nlohmann-json. If
nlohmann-json is missing, CMake downloads it.

| Distribution | Packages |
|---|---|
| Debian / Ubuntu | `build-essential cmake pkg-config libncurses-dev libcurl4-openssl-dev libolm-dev libsqlite3-dev libssl-dev nlohmann-json3-dev` |
| Fedora / RHEL (EPEL) | `gcc-c++ cmake pkgconf ncurses-devel libcurl-devel libolm-devel sqlite-devel openssl-devel json-devel` |
| Arch Linux | `base-devel cmake ncurses curl libolm sqlite openssl nlohmann-json` |
| openSUSE | `gcc-c++ cmake ncurses-devel libcurl-devel libolm-devel sqlite3-devel libopenssl-devel nlohmann_json-devel` |
| Alpine | `build-base cmake ncurses-dev curl-dev olm-dev sqlite-dev openssl-dev nlohmann-json` |

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build      # optional, installs /usr/local/bin/janus
```

After linking, the build strips the binary (`strip --strip-all`) and deletes
the object files, so every build compiles from scratch. For a debug build or
fast incremental rebuilds, configure with `-DJANUS_STRIP=OFF`.

## Usage

```sh
janus                        # asks for your Matrix ID and password the first time
janus -u @me:matrix.org      # pre-fill the user
janus -s https://matrix.example.org -u @me:example.org   # skip .well-known lookup
janus -p work                # a second account in its own profile
```

Session data lives in `$XDG_DATA_HOME/janus/<profile>/` (by default
`~/.local/share/janus/default/`): `store.db` holds the session and keys and
`janus.log` is the debug log. Both files are created with mode 0600.

### Keys

| Key | Action |
|---|---|
| Tab / Shift-Tab | next / previous pane: input → rooms → chat → members |
| Esc | back to the input line, cancel reply/edit |
| Ctrl-N / Ctrl-P, Alt-→ / Alt-← | next / previous room |
| Alt-1 … Alt-0 | jump to room 1 … 10 |
| Ctrl-A / Alt-A | jump to the next room with activity (highlights first) |
| Ctrl-K | quick room switcher (type to filter, Enter to switch) |
| PgUp / PgDn | scroll the chat; scrolling past the top loads older messages |
| F1 | keyboard help · F2 / F3 toggle room list / member list |
| Ctrl-L | redraw · Ctrl-Q or Ctrl-C quit |
| Ctrl-T / Ctrl-Space | complete a nick or /command |
| ↑ / ↓ in the input | input history · Ctrl-R reply to the last message |
| Ctrl-U / Ctrl-W | clear line / delete word · Alt-Enter newline |

In the **chat pane**, ↑/↓ (or j/k) select a message. Then press `r` (or Enter)
to reply, `e` to edit your message, `d` to delete, `+` to react, `i` for
details, `o` to open its link or attachment, or `t` to open its thread (or
start one). `T` lists the room's threads.

While a **thread** is open, what you type goes into the thread (the input
line shows `[thread]`). Tab reaches the thread pane in place of the chat
pane, and the same keys work there. Esc backs out one step at a time: it cancels a reply or edit, returns
to the input line, and then closes the thread. Esc Esc closes it directly.

The **text viewer** scrolls with ↑/↓, PgUp/PgDn and g/G. `/` searches, `n`
and `N` jump to the next and previous match, `w` toggles line wrapping (←/→
scroll sideways when it is off), `s` saves the file and `q` closes the viewer.

**Opening links:** in a graphical session (`DISPLAY` or `WAYLAND_DISPLAY` is
set), links go to `xdg-open` (`open` on macOS). On the Linux console or over
SSH, janus runs `$BROWSER` in the terminal (for example `BROWSER=w3m`) and
comes back when it exits. If `$BROWSER` is not set, the link is shown in a
dialog and copied to the terminal's clipboard (OSC 52). Attachments are saved
with mode 0600 and never overwrite existing files. Only images, audio, video
and PDFs are opened automatically after saving. In the **rooms pane**, Enter opens the selected room. In the
**members pane**, Enter shows the user's devices, `q` opens a DM and `v`
starts verification.

### Commands

`/join` `/part` `/msg` `/me` `/notice` `/topic` `/nick` `/invite` `/kick`
`/ban` `/unban` `/op` `/names` `/whois` `/accept` `/decline` `/create`
`/encrypt` `/reply` `/edit` `/react` `/redact` `/history` `/thread` `/threads`
`/open` `/goto` `/sort`
`/clear` `/devices` `/verify` `/recovery` `/bootstrap` `/backup` `/keys`
`/secrets` `/rekey` `/crypto` `/logout` `/quit`. `/help` lists them all with
their arguments. To send a message that starts with `/`, begin it with `//`.

## Encryption how-to

* **Existing account, for example one you use with Element:** the first time
  you start janus, the session is not verified and old messages show as
  "Unable to decrypt". You can either:
  * type `/recovery` and enter your recovery key or security passphrase. The
    input is masked. janus unlocks secret storage, cross-signs this session
    and restores all room keys from the backup.
  * or type `/verify`, accept the request in Element, and compare the emoji.
    Element then sends this session the cross-signing and backup keys.
* **New account:** `/bootstrap` asks for your password, then creates
  cross-signing keys, secret storage and a key backup, and shows your recovery
  key once. Write it down.
* **Verify someone else:** `/verify @user:server`. If you have a DM with them,
  the verification runs in that room (Element expects this); otherwise it is
  sent to their devices. Afterwards `/whois` shows them as verified, and the
  member list marks verified users with `✓` and verified users with
  unverified devices with `!`.
* `/crypto` shows the status, `/backup` shows the backup state, and `/rekey`
  asks your other devices for keys that are still missing in the current room.

## Notes and limitations

* Encryption uses **libolm**. Its authors deprecated it in 2024 in favour of
  vodozemac (Rust), and it has published timing side-channel weaknesses that
  are hard to exploit remotely. It is still the standard C implementation, is
  packaged by every distribution, and is fully wire-compatible.
* Private keys (Olm account, cross-signing keys, backup key) are stored in
  `store.db`, protected only by file permissions. Use full-disk or home
  directory encryption if your threat model needs it. `/logout` deletes the
  local data.
* Like Element's default setting, room keys are shared with all devices of
  room members, including unverified ones. Messages from unverified devices
  of verified users are marked with a warning.
* Every start does a fresh initial sync with a limited timeline; room state is
  not cached on disk.
* Message text is shown as plain text (`body`). HTML formatting is not
  rendered, but links in it can be opened. Attachments can be downloaded
  (`o`), but there is no upload. There is no QR-code verification (emoji
  only) and no spaces tree.
* Threads: read receipts are unthreaded (reading a room marks its threads as
  read too) and there are no per-thread unread counters.
* On servers using Matrix Authentication Service (MAS), resetting
  cross-signing requires approval in a browser. janus prints the URL.

## Testing

The encryption code has been tested against **matrix-rust-sdk 0.18** (the
crypto stack Element uses) on Synapse 1.166. The tests covered:
* recovery with a recovery key created by the other client, in both directions
* restoring from and uploading to the key backup
* cross-signing trust as seen by each side
* emoji verification as requester and responder, between your own devices and
  across users, over to-device messages and in rooms
* secret sharing after verification
* Element-format key export and import in both directions
* Megolm messages and DMs across several devices

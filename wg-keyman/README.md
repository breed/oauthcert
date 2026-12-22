This SpringBoot server authenticates users with OAuth and lets them submit a WireGuard public key.
If the authenticated user's email matches the list of users, it returns a valid wireguard
configuration (minus the private key) and registers the user's public key as a peer.

# Run modes

The `wg-keyman` jar runs in one of two modes, selected by the first argument:

- **Server mode**: `serve` as the first argument starts the Spring Boot web server described below.
  The systemd unit (`wg-keyman.service`) is configured to pass `serve`.
  ```bash
  java -jar wg-keyman.jar serve
  ```
- **CLI mode**: any other first argument is an administrative subcommand, dispatched via PicoCLI
  **without** booting Spring (no Tomcat, no OAuth). It reads the same configuration the server uses
  (see [Administrative CLI](#administrative-cli)).
- With **no arguments**, the CLI usage/help message is printed.
  ```bash
  java -jar wg-keyman.jar
  ```

# Administrative CLI

CLI mode reuses the server's `application.properties` but does not start Spring. Configuration is
resolved in this order: the `spring.config.location` system property, the `SPRING_CONFIG_LOCATION`
environment variable (set by the systemd unit), `application.properties` in the working directory,
then the in-jar defaults. Command output goes to stdout; diagnostics go to stderr (so `generate`
output can be redirected to a file cleanly). Commands exit `0` on success, `1` on an operation
error, and `2` on a usage error.

The configuration decides which files the CLI rewrites and which command it runs
(`wgmgr.sync-command`), usually as root. So the CLI only uses an `application.properties` that
belongs to root or to the user running it and is not writable by everyone (the same goes for a
symbolic link leading to it). Anything else is refused with an error, rather than skipped: running
the CLI from a shared directory such as `/tmp` must not pick up a file somebody left there. If
`application.properties` belongs to the service account, hand it to root
(`chown root:wgkeyman`, mode `0640`), as described under "Running as a systemd service".

A configuration error (a missing or malformed setting) is reported as a message and exit code `1`.

```bash
# Users (entries in users.lst)
java -jar wg-keyman.jar user list
java -jar wg-keyman.jar user add <HOST_NUMBER> <CN>     # HOST_NUMBER is decimal (IPv4) or hex (IPv6)
java -jar wg-keyman.jar user remove <CN>                # also removes the user's peer and syncs WireGuard

# OAuth-registered peers (managed entries in the peers file)
java -jar wg-keyman.jar peer list
java -jar wg-keyman.jar peer remove <CN>                # removes the managed peer and syncs WireGuard
java -jar wg-keyman.jar peer sync                        # rebuild peers.conf from current state and reload WireGuard

# Permanent peers (manually-maintained, non-OAuth [Peer] sections)
java -jar wg-keyman.jar permpeers list
java -jar wg-keyman.jar permpeers add <PUBLIC_KEY> <ALLOWED_IPS>
java -jar wg-keyman.jar permpeers remove <PUBLIC_KEY>

# Print a user's client config using their registered key (stdout, or -o <file>)
java -jar wg-keyman.jar generate <CN>
```

The CLI can be used while the server is running. The peers file and the users file are the single
source of truth for both:

- every change either process makes is a read-modify-write under a lock file (`<file>.lock`) and
  replaces the file atomically, so concurrent changes are not lost and nobody reads a half-written
  file
- the server re-reads the peers file and the users file whenever they change, and never writes the
  peers file from a stale copy. A peer removed with `peer remove` or `permpeers remove` stays
  removed, and a peer added with `permpeers add` is not wiped by the next web submission. Edits made
  by hand are picked up the same way; run `peer sync` afterwards to apply them to WireGuard.
- removing a user revokes them: `user remove` takes them out of `users.lst` and removes their peer
  in one go, and an emptied `users.lst` means nobody is authorized (it is not ignored). A managed
  peer whose user is no longer in `users.lst` is dropped, and archived, the next time the peers file
  is written.

The directory holding the peers file must allow the service user and whoever runs the CLI to create
files in it (the lock file and the temporary file for the atomic replace). If it does not, a warning
is logged and the file is written in place without cross-process locking.

When run on the deployed server, invoke the CLI as root, pointing it at the deployment config:

```bash
sudo SPRING_CONFIG_LOCATION=/opt/wg-keyman/application.properties \
    java -jar /opt/wg-keyman/wg-keyman.jar user list
```

`users.lst` is owned by root (the service can read it but not change it), so the `user` commands
need root. Files the CLI creates next to the peers file are handed to the owner of that directory,
so running as root does not leave the service with files it cannot use. `generate -o <file>` writes
the config with mode `0600`.

# Who is allowed in

Authorization rests entirely on the email address the identity provider reports, so wg-keyman is
strict about where that address comes from:

- the login must be OpenID Connect: the client registration has to request the `openid` scope
  (`spring.security.oauth2.client.registration.<id>.scope=openid,email,profile`). The address then
  comes from an ID token whose signature, issuer, audience and nonce have been validated, rather than
  from a plain OAuth2 UserInfo lookup. **wg-keyman refuses to start without it.** Setting `scope`
  replaces Spring's defaults, so `openid` has to be listed explicitly.
- the provider must assert `email_verified: true`. A login with the claim missing, false, or in any
  other form is treated as unauthorized.
- addresses are compared in lower case, in `users.lst`, in the peers file and at login, so
  `Alice@Example.com` and `alice@example.com` are the same user. The CLI lists and adds CNs in lower
  case.
- every refused request (not in `users.lst`, unverified address, no address) is logged at `WARN`
  with the address, the provider's subject, the client address and the reason.

# Behind a reverse proxy

wg-keyman speaks plain HTTP and expects a TLS-terminating reverse proxy on the same host. Unless
the configuration says otherwise it:

- listens on `127.0.0.1` only (`server.address`), so the HTTP port cannot be reached around the
  proxy, from the internet or from inside the VPN
- takes the client address, scheme and host from the proxy's `X-Forwarded-*` headers
  (`server.forward-headers-strategy=native`). The proxy must set these itself, overwriting whatever
  the client sent, for example with nginx:
  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8080;
      proxy_set_header Host              $host;
      proxy_set_header X-Forwarded-Host  $host;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-For   $remote_addr;
  }
  ```
- marks the session cookie `Secure`, `HttpOnly` and `SameSite=Lax`, and ends idle sessions after 15
  minutes (`server.servlet.session.*`). Because the cookie is `Secure`, signing in only works over
  HTTPS; for local development over plain HTTP set `server.servlet.session.cookie.secure=false`.
- sends `Strict-Transport-Security` on HTTPS responses and a `Content-Security-Policy` that allows
  only its own stylesheets and scripts (no inline script or style, no framing, forms post back to
  the same origin only)

These are defaults of the application rather than of the `application.properties` in the jar, so a
deployment whose own properties file predates them gets them too.

Each signed-in page has a **Sign out** button (`POST /logout`), which ends the session. A login that
is not allowed in (see above) does not keep a session at all.

# HTTP endpoints

- /wg endpoints do the following
  - use oauth to authenticate the client
  - matches the client id with the user list
  - adds the public key to the wireguard config using the address from the user list and the public key that client supplies

# Wireguard configuration

- public keys are globally unique: a key already registered to another user or to a permanent peer
  is rejected (a user may re-submit their own current key). This applies to both the `/wg` submission
  and the `permpeers add` command.
- public keys are validated before they reach the peers file: a key must be the canonical base64
  spelling of 32 bytes (exactly what `wg pubkey` prints), must not be all zeroes, and must not be the
  server's own `wgmgr.server-public-key`. `wireguard-tools` refuses to load a config containing a
  non-canonical key, so one such key would otherwise block every later peer update.
- when a new public key is supplied for a user the wireguard configuration is updated
  - the user's IP address is constructed from the VPN network address and the users HOST_NUMBER
  - the user's IP address and public key is added to the wireguard configuration
  - comments are added to the entry indicating
    - the date it was added (`# Generated by wg-keyman on ...`)
    - the user it belongs to (`# wg-keyman-cn: <CN>`). This line is how wg-keyman recognizes whose
      entry it is; do not edit it. Entries written by earlier versions, which carry the name as a
      bare `# <CN>` comment, are still read and are rewritten in the new form on the next change.
- the peers file is read the way `wg` reads it: `#` starts a comment anywhere on a line, and case
  and spacing in `[Peer]` and in setting names do not matter. `[Peer] # laptop` and
  `publickey=...` are understood, and a section other than `[Peer]` is kept as it is.
- re-submitting the key a user already has registered changes nothing: the config is returned, but
  the peers file is not rewritten and WireGuard is not reloaded.
- when a peer entry is replaced or removed, the superseded entry is appended to the peers file with a
  `.old` extension.
  - the archived entry is commented out
  - a comment is added to the entry indicating when it was archived
  - only the superseded entry is archived, never the rest of the peers file
  - the archive is capped at 1 MiB: when it would grow past that it is renamed to `.old.1` (replacing
    any earlier one) and a new archive is started
- `POST /wg/submit` is rate limited per user (5 submissions a minute by default); further submissions
  get `429 Too Many Requests` until the window passes.
- the sync command is killed if it has not finished within `wgmgr.sync-timeout-seconds`; the key is
  still registered and the user is shown a warning.
- when the sync command fails, times out or cannot be started, or the peers file cannot be written,
  the user (and the CLI's `Warning:` line) is told only that it happened. The command's output, its
  exit code and any file paths go to the log (standard error, so `journalctl -u wg-keyman` for the
  service), together with the user whose submission was affected.

# SpringBoot variables

- wgmgr.server: the VPN IP address of the wireguard server. Must be an IP address; no user is given
  this address.
- wgmgr.network: the VPN network address
- wgmgr.server-endpoint: the host:port of the internet address of the wireguard server
- wgmgr.server-public-key: the WireGuard server's public key, exactly as `wg show <interface>
  public-key` prints it. The server does not start with the placeholder from the sample
  configuration or with anything else that is not a valid key.
- wgmgr.users-file: path to users list file (reloaded automatically when changed; an empty file
  means nobody is authorized)
- wgmgr.peers-file: path to WireGuard peers config file (default: peers.conf)
- wgmgr.interface: WireGuard interface name (default: wg0): 1 to 15 letters, digits or `_=+.-`
- wgmgr.sync-command: what to run after the peers file changes. `none` runs nothing and leaves it
  to the `wg-keyman-sync@.path` unit (recommended, see below). Any other value is run as a command.
  If unset, the legacy default `sudo -n systemctl reload wg-quick@<interface>` is used, with a
  warning: it needs sudo, which does not work under `NoNewPrivileges=true`.
- wgmgr.sync-timeout-seconds: how long the sync command may run before it is killed (default: 10)
- wgmgr.submit-rate-limit: key submissions allowed per user per window; 0 disables the limit (default: 5)
- wgmgr.submit-rate-window-seconds: length of the rate-limit window (default: 60)

# Important files

- users.lst: List of valid common names mapped to addresses

# users.lst file format

- each line has a HOST_NUMBER followed by whitespace followed by the CN of the user
  if the network is an IPv4 network, HOST_NUMBER will be decimal, otherwise it will be hexadecimal
- lines that start with # are treated as a comment
- blank lines are ignored
- a line is ignored, with a warning naming its line number, and its user is **not** authorized, if
  - the HOST_NUMBER is out of range: 1-254 for IPv4 (it replaces the last octet of the network
    address), 1-ffff for IPv6 (it is appended as one group)
  - the resulting address is outside `wgmgr.network`, is its network or broadcast address, or is the
    server's own address (`wgmgr.server`)
  - the HOST_NUMBER or the CN is already used by an earlier line (the first line keeps it)
  - the CN contains whitespace or control characters

  `user add` applies the same rules before it writes anything, so these only arise in a file edited
  by hand. Check the service log after editing the file.

# Running as a systemd service

## Privilege model

The web service is exposed to the internet, so it is given as little as possible:

- it runs as the unprivileged user `wgkeyman`, with no sudo rule and `NoNewPrivileges=true`
- the only thing it can write is `/opt/wg-keyman/data`, which holds the peers file. Its jar, its
  `application.properties` (OAuth client secret, sync command) and `users.lst` belong to root and
  are read-only to it
- it never sees `/etc/wireguard/wg0.conf`. The peers file is a **separate file holding only
  `[Peer]` sections**. Do not point `wgmgr.peers-file` at a wg-quick config: that would let the
  service read the server's private key and edit the `PostUp`/`PreDown` commands wg-quick runs as
  root. (wg-keyman logs a warning if it finds an `[Interface]` section in the peers file.)
- applying the peers file to WireGuard is done by root, in `wg-keyman-sync`, started by a systemd
  path unit when the file changes. The script trusts nothing in the file: it refuses anything but
  `[Peer]` sections with `PublicKey`, `AllowedIPs`, `PresharedKey`, `Endpoint` and
  `PersistentKeepalive`, rebuilds the peers from the values that passed, appends them to the output
  of `wg-quick strip wg0`, and applies the result with `wg syncconf`

What the service can still do is its job: decide which public keys are peers and which address each
one gets.

| Path | Owner | Mode | |
|------|-------|------|---|
| `/opt/wg-keyman/` | `root:wgkeyman` | `0750` | |
| `/opt/wg-keyman/wg-keyman.jar` | `root:wgkeyman` | `0640` | |
| `/opt/wg-keyman/application.properties` | `root:wgkeyman` | `0640` | holds the OAuth client secret |
| `/opt/wg-keyman/users.lst` | `root:wgkeyman` | `0640` | |
| `/opt/wg-keyman/data/` | `wgkeyman:wgkeyman` | `0700` | the service's only writable path |
| `/opt/wg-keyman/data/peers.conf` (`.old`, `.lock`) | `wgkeyman:wgkeyman` | `0600` | created by the service |
| `/etc/wireguard/wg0.conf` | `root:root` | `0600` | `[Interface]` and any peers root manages itself |
| `/usr/local/sbin/wg-keyman-sync` | `root:root` | `0755` | |

## Build the jar

```bash
mvn package -pl wg-keyman
```

## Create system user

```bash
sudo useradd -r -s /bin/false wgkeyman
```

## Install files

```bash
sudo install -d -o root -g wgkeyman -m 0750 /opt/wg-keyman
sudo install -d -o wgkeyman -g wgkeyman -m 0700 /opt/wg-keyman/data
sudo install -o root -g wgkeyman -m 0640 wg-keyman-*.jar /opt/wg-keyman/wg-keyman.jar
sudo install -o root -g wgkeyman -m 0640 application.properties users.lst /opt/wg-keyman/
```

Edit `/opt/wg-keyman/application.properties` with your configuration. For this layout it needs:

```properties
wgmgr.users-file=/opt/wg-keyman/users.lst
wgmgr.peers-file=/opt/wg-keyman/data/peers.conf
wgmgr.sync-command=none
```

## Install the WireGuard sync

```bash
sudo install -o root -g root -m 0755 wg-keyman-sync /usr/local/sbin/wg-keyman-sync
sudo install -o root -g root -m 0644 wg-keyman-sync@.service wg-keyman-sync@.path /etc/systemd/system/
sudo install -d /etc/systemd/system/wg-quick@wg0.service.d
sudo install -o root -g root -m 0644 wg-quick-wg-keyman.conf /etc/systemd/system/wg-quick@wg0.service.d/wg-keyman.conf
sudo systemctl daemon-reload
sudo systemctl enable --now wg-keyman-sync@wg0.path
```

- `wg-keyman-sync@wg0.path` runs the sync whenever `/opt/wg-keyman/data/peers.conf` changes
- the `wg-quick@wg0` drop-in runs it when the interface is started, and replaces the stock reload
  (which would drop every peer that is not in `wg0.conf`)

For an interface other than `wg0`, use its name as the instance (`wg-keyman-sync@wg1.path`, and
`wg-quick@wg1.service.d`). If the peers file lives elsewhere, change the path in the three unit
files.

To check a peers file without touching WireGuard (needs no privileges):

```bash
wg-keyman-sync --check wg0 /opt/wg-keyman/data/peers.conf
```

To apply it by hand:

```bash
sudo systemctl start wg-keyman-sync@wg0.service
journalctl -t wg-keyman-sync
```

## Install and start the service

```bash
sudo install -o root -g root -m 0644 wg-keyman.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wg-keyman
```

## Check status and logs

```bash
sudo systemctl status wg-keyman
sudo journalctl -u wg-keyman -f
```

## Moving an existing installation to this layout

If `wgmgr.peers-file` currently points at `/etc/wireguard/wg0.conf` (or the service reloads
WireGuard through a sudoers rule):

1. `sudo systemctl stop wg-keyman`
2. move the `[Peer]` sections wg-keyman should manage out of `wg0.conf` into
   `/opt/wg-keyman/data/peers.conf` (owner `wgkeyman`, mode `0600`), keeping their comment lines.
   `[Interface]`, and any peer you would rather only root can change, stay in `wg0.conf`
3. `sudo chown root:root /etc/wireguard/wg0.conf && sudo chmod 600 /etc/wireguard/wg0.conf`
4. fix the ownership and modes under `/opt/wg-keyman` as in the table above, and move an existing
   `peers.conf.old` into `data/` too. If it was written by an older version it may contain a
   commented-out copy of the server's private key: check it, and delete it if so
5. set `wgmgr.peers-file` and `wgmgr.sync-command=none`, and install the sync units as above
6. `sudo rm /etc/sudoers.d/wgkeyman`
7. `sudo systemctl daemon-reload && sudo systemctl reload wg-quick@wg0 && sudo systemctl start wg-keyman`
8. `sudo wg show wg0 peers` should list the peers from both files

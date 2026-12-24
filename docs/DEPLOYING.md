# rootpass: running rootpassd

Neither client presets a server: a user gives the address of one they run or choose ([CLI-13]). A server holds
ciphertext only ([SRV-1]), but rootpass is not externally reviewed and comes with no guarantee: back up the server's
data. Identities with a master password and rootcard identities are both served by default, and either can be turned off
(below). A user moves from one server to another under Sync, *Move to another server* ([CLI-14]).

`rootpassd` speaks plain HTTP/1.1 on a loopback port and needs a TLS proxy in front of it (THREAT_MODEL.md AR-P11). The
origin it is configured with is part of every sign-in ([SRV-5]) and proof ([SRV-3]); changing it signs every device out
and makes them register again.

## Install with Docker

The image `ghcr.io/rootcard/rootpassd` is made for x86_64 and arm64 at every release (since 0.8.0), and nothing has to
be built. [deploy/compose.yaml](../deploy/compose.yaml) runs it together with Caddy, which gets the TLS certificate. It
needs Docker Compose 2.24 or later, a domain name that points to the machine, and ports 80 and 443 free and reachable:

```bash
mkdir rootpass && cd rootpass
curl -fLo compose.yaml https://github.com/rootcard/rootpass/releases/latest/download/compose.yaml
echo 'ROOTPASS_DOMAIN=pass.example.org' > .env      # your domain
docker compose up -d
```

Then type `https://` and the domain in the client, under Sync, and do the checks at the end of this page.

- **Settings:** add any `ROOTPASSD_…` from below to `.env` and run `docker compose up -d` again. The compose file limits
  the whole server to 100 identities and 256 MiB, since anybody who finds it can make an identity:
  `ROOTPASSD_MAX_IDENTITIES` and `ROOTPASSD_MAX_TOTAL_MIB` change that.
- **Upgrade:** read the release notes, then `docker compose pull && docker compose up -d`. `ROOTPASSD_VERSION=X.Y.Z` in
  `.env` stays at one version.
- **Data:** it is kept in a volume and outlives restarts and upgrades. *Where Docker keeps the data* below says what
  removes it, and how to back it up and restore it.
- **Log:** `docker compose logs rootpassd`.

With a TLS proxy of your own, run only the image, and set the proxy up as below:

```bash
docker run -d --name rootpassd --restart unless-stopped -p 127.0.0.1:8788:8788 -v rootpassd:/data \
  -e ROOTPASSD_URL=https://pass.example.org -e ROOTPASSD_TRUST_PROXY=1 ghcr.io/rootcard/rootpassd
```

Keep `127.0.0.1:` in `-p`: without it, Docker opens the port to the network, past most firewalls. This way has no limits
for the whole server until you set them. Keep `-v rootpassd:/data` too, every time you make the container again: it is
what keeps the data (below). To upgrade, `docker pull ghcr.io/rootcard/rootpassd`, `docker rm -f rootpassd`, and run the
same command again.

### Where Docker keeps the data

Everything the server has to keep is in `/data` in the container, one file per identity. Leave `ROOTPASSD_DATA` as it is
with Docker, and mount something that lasts at `/data`:

| Installed with | The data is in | Outlives | Is deleted by |
|---|---|---|---|
| `compose.yaml` | the volume `rootpass_data` | a restart, an upgrade, `docker compose down` | `docker compose down -v`, `docker volume rm` |
| `docker run -v rootpassd:/data` | the volume `rootpassd` | a restart, `docker rm`, a new container with the same `-v` | `docker volume rm` |
| `docker run` without `-v` | a volume without a name | a restart only: a new container starts **empty** | `docker rm -v`, `docker volume prune` |

`docker volume prune --all` also deletes a named volume when no container uses it, such as after `docker compose down`.

**A folder of your own** instead of the volume, for example on a disk that is backed up. rootpassd runs as user 65532,
and the folder must belong to that user: otherwise the server starts, but stops with `cannot write the state: Permission
denied` when the first identity is made. Put the mount in a file of its own, `compose.override.yaml`, which Docker Compose
reads by itself, so that a newer `compose.yaml` does not undo it:

```bash
sudo install -d -o 65532 -g 65532 /srv/rootpassd
cat > compose.override.yaml <<'EOF'
services:
  rootpassd:
    volumes:
      - /srv/rootpassd:/data
EOF
docker compose up -d
```

With `docker run`, use `-v /srv/rootpassd:/data`. The folder starts empty: to move from a volume, make a backup first and
restore it after the change.

**Check it** once a device syncs: run `docker compose up -d --force-recreate rootpassd`, then
`docker compose logs rootpassd`. The new container's line `holds 1 of 100 identities` must count what was there before.

**Back up**, also while the server runs, and keep the copy on another machine:

```bash
docker compose cp rootpassd:/data "backup-$(date +%F)"      # a name that does not exist yet
```

**Restore**, on the same machine or a new one where the server is installed with the same domain:

```bash
docker compose stop rootpassd
docker compose cp backup-2026-12-24/. rootpassd:/data        # with the /. at the end
docker compose start rootpassd
docker compose logs rootpassd                                # says how many identities it holds
```

A restore puts back the files of the backup and leaves other files as they are. A device that is ahead of the backup
uploads what the server lacks at its next sync ([CLI-8]). The devices that may sign in are again those of the backup: one
added since is refused, and one removed since is known to the server again, though it cannot read what was written after
its removal ([ROT-1]). With `docker run`, use the same commands with `docker` in place of `docker compose`.

## Install without Docker

Every release (since 0.8.0) has a static binary that runs on any Linux, for `x86_64` and `aarch64`:

```bash
name=rootpassd-linux-$(uname -m)
curl -fLO https://github.com/rootcard/rootpass/releases/latest/download/$name.tar.gz
curl -fLO https://github.com/rootcard/rootpass/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS && tar -xzf $name.tar.gz
sudo install -m 755 $name/rootpassd /usr/local/bin/
sudo install -m 644 $name/rootpassd.service /etc/systemd/system/
sudoedit /etc/systemd/system/rootpassd.service       # set ROOTPASSD_URL to your address
sudo systemctl daemon-reload && sudo systemctl enable --now rootpassd
```

Then set up the TLS proxy (below). To upgrade, read the release notes, install the new binary the same way and run
`sudo systemctl restart rootpassd`; the service file stays yours.

To build it yourself: `cargo install rootpass-server --locked`, or `cargo build --release -p rootpass-server` in the
repository. `sh scripts/package-server.sh` makes the files of a release, and [deploy/Dockerfile](../deploy/Dockerfile)
the image.

## Settings

[deploy/rootpassd.service](../deploy/rootpassd.service) lists the settings with their defaults. They are environment
variables, the same with and without Docker.

`ROOTPASSD_DATA` ending in `/` (or naming an existing directory) keeps one file per identity, `<account id>.json`; a
change rewrites only that identity's file, atomically and synced to disk, and forgetting an identity deletes its file
([SRV-19]). Any other path is a single state file rewritten whole on every change, which suits only small servers. To
move from a single file, stop rootpassd, run `rootpassd split <state file> <new empty directory>`, point
`ROOTPASSD_DATA` at the directory (with a trailing `/`) and start it again. Back the directory up like any database. The server keeps only each store's current head and its records: a deleted
item or store is gone from it at once (SPEC §17 question 5), so users restore mistakes from an export or another
device, not from the server.
It holds rootcard logs, device public keys and ciphertext, no secrets. Sessions live in memory: a restart signs devices out, and they sign
in again with their device key on the next sync.

**Kinds of identity** ([SRV-20]). `ROOTPASSD_PASSWORD_ACCOUNTS=0` turns off identities with a master password, which
the clients preselect at setup; `ROOTPASSD_ROOTCARD_ACCOUNTS=0` turns off rootcard identities. Any value but `1` or `0`,
or both at `0`, stops the start with a message. Turning a kind off also refuses the identities of that kind the server
already holds: their devices keep their stores and stop syncing, and their owners can no longer delete their data here.
So tell them first, to move or to delete. Their files stay in `ROOTPASSD_DATA` until you delete them: with rootpassd
stopped, remove `U….json` for a password identity (its account id starts with `U`), any other `<account id>.json`
for a rootcard one.

**Upgrading from 0.6.2 or earlier:** password identities were off unless `ROOTPASSD_PASSWORD_ACCOUNTS=1` was set. They
are now on by default, so set it to `0` before the upgrade to keep them off. `1` works as before. Any other value, which
used to mean off, is now refused.

**A server open to anyone** (with password identities on, as by default, anybody can make identities): set both limits
for the whole server above. Set an alarm on the disk and the process's memory too. Take the backup somewhere else than the same disk, and try a restore.

**Limits** ([SRV-10], [SRV-25]). `ROOTPASSD_MAX_TOTAL_MIB` is a hard limit: at it the server refuses new identities, new
stores and changes that make a store larger, for everyone, while reading, deleting, edits that keep an item's size and
revoking devices go on. rootpassd holds everything in memory as well as on disk. Measured at start, it takes 1 to 1.7
times what the limit counts, and requests come on top (below), so keep the limit at about a quarter of the memory the process
may use: 128 for 512 MB, there with `ROOTPASSD_MAX_MIB=16` (see uploads below). An identity takes at
least 16 KiB and each store at least another 16 KiB of it.

Large requests and answers in progress share `ROOTPASSD_MAX_IN_FLIGHT_MIB` ([SRV-26], 64 by default, at least 8). When
it is used up, clients are told that the server is busy and try again at their next sync. Raise it, and the memory limit
with it, if that happens in normal use. While a store is taken in, which happens one at a time, it needs about four times
the size of its upload: measured, 250 MB for one of 55 MiB, which is close to the largest ([SRV-11]), and 95 MB for
10 000 small items (16 MiB). Uploads that wait share the budget above, and one that cannot fit in `ROOTPASSD_MAX_MIB` is
refused before it is read, so a lower quota bounds this too. Measured with `ROOTPASSD_MAX_MIB=16` and
`ROOTPASSD_MAX_TOTAL_MIB=128`, nearly full, with five uploads of 16 MiB at once: 280 MB in all.

When users say that sync reports a full server:

1. Look in the log. rootpassd writes what it holds at start, and at a refusal (at most once a minute) the setting that
   caused it: `refused a request over ROOTPASSD_MAX_MIB; holds 12 of 1000 identities and 40 of 128 MiB`.
2. Raise that setting (for `ROOTPASSD_MAX_TOTAL_MIB`, the memory limit with it) and restart. Nothing held is lost.
3. The clients kept their changes and upload them at their next sync: at an unlock, after an edit or with *Sync now*.

A store that would take more than 63 MiB as JSON (about 47 MiB of what the limits count) is refused with `too_large`,
whatever the settings, since no client could read it ([SRV-28]). The user has to delete items; raising a limit does not
help, and the log names no setting.

Limits can be lowered the same way, also below what is held: nothing is deleted, and what is over the limit can still be
read, edited and made smaller. There is no limit for a single identity: raise `ROOTPASSD_MAX_MIB` for everyone, since
`ROOTPASSD_MAX_TOTAL_MIB` still bounds the whole.

**Upgrading from 0.6.2 or earlier with `ROOTPASSD_MAX_TOTAL_MIB` set:** until then it stopped only new identities and new
stores, and logs and the 16 KiB steps were not counted. Check after the start that the log shows room left.

## TLS proxy (Caddy)

```caddyfile
pass.example.org {
	reverse_proxy 127.0.0.1:8788 {
		header_up X-Forwarded-For {remote_host}
	}
	request_body {
		max_size 64MiB
	}
	log {
		output discard
	}
}
```

A store is uploaded in one request of up to 64 MiB ([SRV-11]), so the proxy must let that through (nginx:
`client_max_body_size 64m;`). With a lower limit there, a large store's first upload, import or key rotation fails, and
other sync goes on.

**Upgrading from 0.6.3 or earlier:** the limit was 8 MiB; raise the proxy's.

Request bodies are never logged ([SRV-10]); the proxy should not log them either. `ROOTPASSD_TRUST_PROXY=1` is safe only
when the port is reachable from the proxy alone (the default listen address is 127.0.0.1). rootpassd then takes the
client address from the last element of `X-Forwarded-For`, the one the proxy added, so a proxy that appends
(nginx's `$proxy_add_x_forwarded_for`) works as well as one that replaces the header, as Caddy does above. It must be
exactly one proxy: behind two, the last element is the first proxy's address and every client shares one rate limit.

rootpassd refuses requests that a browser sends for a web page ([SRV-27]): it reads the `Origin` header, so the proxy
must pass that header on unchanged, as proxies do unless told otherwise. The clients are not affected.

**Direct sync** ([SRV-16]–[SRV-18]): an identity that chooses `direct` keeps no store here; the server only queues
signals in memory for 60 s. Without `ROOTPASSD_ICE`, two devices connect only when they reach each other directly (the
same network). For devices on different networks, run a STUN/TURN server such as coturn and list it in
`ROOTPASSD_ICE` (in a systemd unit, quote the whole assignment; in `.env`, put the value in single quotes). The list,
TURN credentials included, is given only to signed-in devices; a TURN server relays DTLS-encrypted traffic it cannot read.

## Checks after a deploy

```bash
curl -s -X POST https://pass.example.org/v0/challenge -d '{"account":"<a rootcard account id>"}'   # {"challenge":…,"expires":…}
curl -s -o /dev/null -w '%{http_code}\n' https://pass.example.org/v0/stores                       # 401
```

With rootcard identities off, the first answers `{"code":"not_allowed"}`; try it with a password identity's account id.

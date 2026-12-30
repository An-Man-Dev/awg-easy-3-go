# Configuration

[Guide](index.md) · [Русский](../ru/configuration.md)

## Where settings live

Settings are split between the installer, the application environment, and the database. This determines where to make a change and whether it affects an existing installation.

1. The **installer** reads deployment options and writes `/opt/awg-panel/install.conf` and Compose configuration.
2. **Compose/process environment** configures ports, bind addresses, IPv6, paths, and initial values for a new database.
3. **SQLite and the web panel** store accounts, devices, keys, quotas, export defaults, the VPN endpoint, and panel origin.

Once the database has been created, it holds the active password and addresses. Changing the initial password, `AWG_HOST`, or `AWG_PUBLIC_ORIGIN` in the environment will not replace those values. Use the panel to change passwords and **Addresses** to change addresses. Ports, published TCP/UDP bindings, Docker networks, the external proxy, and file paths remain deployment settings.

The installer reads one configuration file. With `--update`, it always uses `/opt/awg-panel/install.conf`. For a normal installation, the order is:

1. The file explicitly supplied with `--config`.
2. `install.conf` beside the script.
3. `.env` beside the script.
4. The installed `/opt/awg-panel/install.conf`.

It uses the first applicable option rather than merging files. Environment variables override the file, and missing values are prompted for or given defaults.

The supplied `.env.example` is for Compose and contains options the installer does not accept. For `--config`, create a separate file using the keys below.

## Installer options

| Key | Default / purpose |
| --- | --- |
| `AWG_HOST` | Required VPN domain or IP, without scheme, port, or brackets |
| `AWG_PORT` | `51820`, VPN UDP port, 1–65535 |
| `AWG_PANEL_PORT` | `8881`, panel port inside the VPN, 1–65535 |
| `AWG_EXTERNAL_PANEL_BIND` | Empty disables the external listener. The installer accepts `0.0.0.0:PORT` or `172.30.88.2:PORT` inside the container |
| `AWG_EXTERNAL_PANEL_PUBLISH` | `127.0.0.1:AWG_PANEL_PORT`, host publication of that listener |
| `AWG_PUBLIC_ORIGIN` | Empty; external HTTPS origin without a path, e.g. `https://panel.example.com` |
| `AWG_TRUSTED_PROXIES` | `172.30.88.1/32`; comma-separated trusted proxy CIDRs |
| `AWG_IPV6_MODE` | `auto`; accepts `auto`, `nat66`, `disabled` |
| `AWG_MEMORY_LIMIT` | `256m`, whole-container memory limit; positive integer followed by `m` or `g` |
| `AWG_PASSWORD` | Initial password: prompted or generated. A new database requires 12–256 bytes |

By default the installer restricts HTTP publication on the host to `127.0.0.0/8`. An isolated network can opt in with `--allow-insecure-http`. Plain HTTP sends passwords and cookies without encryption.

With a public HTTPS address configured, only that address and the internal VPN panel addresses pass the `Origin` check. Configure the trusted proxy to overwrite `X-Forwarded-Proto` with a single `https` or `http` value and supply the actual client address in `X-Forwarded-For`. The panel reads all header lines from right to left until the first untrusted address.

Both `auto` and `nat66` need working IPv6 on the host. The installer checks for a public IPv6 address and route, and falls back to IPv4-only if either is missing. With direct Compose, also include `compose.ipv6.yml` to enable the IPv6 network.

## Additional Compose options

See [`.env.example`](../../.env.example), [base Compose](../../docker-compose.yml), [external](../../compose.external.yml), and [IPv6](../../compose.ipv6.yml).

| Key | Default / purpose |
| --- | --- |
| `AWG_UDP_PUBLISH_HOST` | `0.0.0.0`, host address for UDP publication |
| `AWG_DOCKER_SUBNET` | `172.30.88.0/24`, Docker bridge subnet |
| `AWG_DOCKER_IPV6_SUBNET` | `fd42:9::/64`, bridge IPv6 subnet with its overlay |
| `AWG_ADMIN_PASSWORD_PATH` | `./secrets/admin-password`, host file mounted at `/run/secrets/admin-password` |
| `AWG_TOTP_KEY_FILE` | `/data/totp.key`, container path; provide persistent storage for any override |

In a direct Compose installation, `AWG_TRUSTED_PROXIES` is empty by default. Set it explicitly if you use a reverse proxy for HTTPS access.

`AWG_EXTERNAL_PANEL_PUBLISH` is an installer option only. The repository’s `compose.external.yml` publishes the TCP port on host loopback; use a custom overlay if you need a different binding.

## Binary environment

Custom deployments can set `AWG_DATA_DIR` (default `/data`), `AWG_WEB_DIR` (`/app/web`), `AWG_PASSWORD_FILE`, and `AWG_TOTP_KEY_FILE`. If no TOTP key path is supplied, the key is stored in the data directory.

The application reads `AWG_PASSWORD_FILE` when creating a new database, and that file takes precedence over `AWG_PASSWORD`. Changing its contents later does not reset an existing account’s password.

The password file has two paths: `AWG_ADMIN_PASSWORD_PATH` tells Compose which file to mount from the host, while `AWG_PASSWORD_FILE` tells the application where to read it inside the container. The binary’s environment options listed here are not automatically accepted by the installer.

## Web settings

Only the superadministrator can change global settings.

| Settings field | Accepted values and effect |
| --- | --- |
| Server name | 1–64 bytes, no control characters or surrounding spaces. Names the panel, the connection in new links and QR codes, and the `.conf` file. With the default name `AWG Panel`, exports use the VPN hostname or IP address. |
| DNS | One or two distinct IP addresses; defaults to `1.1.1.1`, `9.9.9.9` (second address becomes `2606:4700:4700::1111` with IPv6) |
| MTU | 1280–9000; default 1280 |
| Keepalive | 0–65535 seconds; default 25, 0 disables periodic keepalive |
| Client routes | 1–64 distinct network CIDRs; defaults to `0.0.0.0/0` and, with IPv6, `::/0` |

When you change DNS or **Client routes** (`AllowedIPs`), confirm the change with your current password. If you have two-factor authentication enabled, enter your authenticator code instead. If someone saved changes in another tab, reload the settings and review them before saving again.

DNS, MTU, routes, and keepalive are used when a profile is exported. Update the configuration on an existing device for these changes to take effect. If its private key is stored on the server, download the profile again; otherwise, edit it manually or reissue the device. Changing client routes does not remove server-side guest isolation.

Use **Addresses** to change the VPN domain or IP and the external panel origin. Changing only the panel address leaves the VPN Endpoint unchanged. If the VPN server address changes, update DNS and the Endpoint in client profiles.

Saving addresses ends existing web sessions. The new panel address should already reach the server at that point, since the application does not modify A/AAAA records, Caddy configuration, certificates, published ports, or external firewalls.

If an incorrect address prevents access to the panel, use a home connection or [offline recovery](operations.md). Check application status after changing network settings: a database write does not by itself mean that AWG and nftables have accepted the configuration.

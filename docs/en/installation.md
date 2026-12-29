# Installation

[Guide](index.md) · [Русский](../ru/installation.md)

## Preparation

Install on a Linux server with root access, Docker Engine and Compose v2 running, Git, and `/dev/net/tun`. The installer also uses Bash, `ip`, `flock`, and standard Linux utilities. Prepare Docker, the host firewall, and any reverse proxy separately.

The build downloads base images, Go dependencies, and AmneziaWG component sources, so the server needs access to those sources.

Check the environment:

```sh
sudo docker info >/dev/null
sudo docker compose version
test -c /dev/net/tun
```

Allow inbound UDP on your VPN port (51820 by default) in both host and provider firewalls. For external HTTPS access, also configure DNS, a reverse proxy, and its inbound ports. VPN-only panel access does not require a public panel TCP port.

The container runs on a dedicated Docker bridge network. The Compose setting `internal: false` allows VPN clients to reach the internet; it does not enable host networking. Before installing, check that the Docker subnet `172.30.88.0/24` does not overlap your networks. The VPN itself uses the fixed subnets `10.8.0.0/24` and `fd42:8::/64`.

The panel manages the VPN interface and nftables. It runs as UID 0 inside the container with all capabilities dropped except `NET_ADMIN`. Keep the dedicated network and mount only the required directories. Devices in the `home` group can reach all network services listening on accessible container addresses. Host networking or additional services in the same network namespace would expand that access.

## Interactive installer

Run the installer from a dedicated temporary clone when using `main`: after a successful installation, it removes that directory, including uncommitted files. The installer keeps the source directory when installing from a ZIP or tar.gz archive, from another branch, or when it cannot verify the branch.

```sh
git clone --branch main --single-branch https://github.com/An-Man-Dev/awg-easy-3-go.git /tmp/awg-panel-src
cd /tmp/awg-panel-src
sudo ./install.sh
cd /
```

At the prompts, enter the server domain or IP without a scheme or port. Leave external access disabled if you only need access through the VPN. You can supply a password or leave it blank to generate one.

The installer places its files in `/opt/awg-panel`, with the database at `data/panel.db` and the initial password in the private `admin-password` file. The installer mounts it only for `--initialize` and omits the password from the generated `install.conf`. After signing in successfully, change the password and remove the initial file from the host. A direct Compose deployment still uses the configured file mount.

The installer builds the image, writes the Compose configuration, and checks that the application starts. Only the explicit `--prune-docker` flag runs `docker image prune -f` and `docker builder prune -f`. This can affect the build cache of other projects on the same Docker host. Caddy configuration and data backups are handled separately.

## Configuration file or environment

Create a root-only file, such as `/root/awg-install.conf`:

```ini
AWG_HOST=vpn.example.com
AWG_PORT=51820
AWG_PANEL_PORT=8881
AWG_EXTERNAL_PANEL_BIND=
AWG_IPV6_MODE=disabled
AWG_MEMORY_LIMIT=256m
```

```sh
sudo chmod 600 /root/awg-install.conf
sudo ./install.sh --config /root/awg-install.conf
```

If the file does not specify a password, an interactive run prompts for one; a run without a terminal generates one. For an unattended installation, you can add `AWG_PASSWORD` to the same private file. Keep any file containing a password out of Git.

The file is read as literal `KEY=value` pairs, not as a shell script: variables and commands are not expanded. Omit `export`, spaces around `=`, and comments after values. For `AWG_PASSWORD`, every character after `=` counts, including quotes. Other keys allow matching outer quotes. Unknown keys are rejected. These rules differ from the Compose `.env` format.

Environment variables reaching the installer process override the file. For a non-secret setting:

```sh
sudo env AWG_HOST=vpn.example.com ./install.sh --config /root/awg-install.conf
```

See the [configuration reference](configuration.md) for every option and file selection order.

## Direct Compose installation

With direct Compose, the clone remains the working directory: Compose mounts `./web` from it and stores data in the project’s `data` named volume. Do not combine this method with the installer on the same Docker daemon, as both use the project name `awg-panel` and the same network names.

```sh
git clone https://github.com/An-Man-Dev/awg-easy-3-go.git
cd awg-easy-3-go
cp .env.example .env
mkdir -p secrets
chmod 700 secrets
(umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > secrets/admin-password)
```

Set `AWG_HOST` and any other needed options in `.env`. The password file must contain 12–256 bytes. For rootful Docker without UID remapping, run `sudo chown 0:0 secrets/admin-password` and `sudo chmod 600 secrets/admin-password`. With UID remapping, set the owner to the host user mapped to container UID 0. The container lacks `DAC_OVERRIDE` and cannot read another user's private file. Run Docker commands as a user with daemon access, or use `sudo`.

Run `--initialize` only on first installation, with the same Compose files as the service. If the database disappears, check the volume and restore the data. Normal startup requires an existing database.

```sh
docker compose config --quiet
docker compose run --build --rm -T --no-deps panel --initialize
docker compose up -d --build --wait
```

The default publishes only UDP, over IPv4. Add the external-panel overlay if needed:

```sh
docker compose -f docker-compose.yml -f compose.external.yml run --build --rm -T --no-deps panel --initialize
docker compose -f docker-compose.yml -f compose.external.yml up -d --build --wait
```

This overlay publishes the panel on the host’s `127.0.0.1:8881`. If the host has working IPv6, add `-f compose.ipv6.yml`. To use both external access and IPv6, include both overlays in the same command and keep that set of `-f` arguments for later operations.

The IPv6 overlay configures the container network. Incoming UDP over IPv6 also depends on the published address and host networking. Bind mounts already include SELinux labels for Fedora, so SELinux can remain enabled.

## External HTTPS panel

For a panel named `panel.example.com`, use these installer settings:

```ini
AWG_EXTERNAL_PANEL_BIND=0.0.0.0:8881
AWG_EXTERNAL_PANEL_PUBLISH=127.0.0.1:8881
AWG_PUBLIC_ORIGIN=https://panel.example.com
AWG_TRUSTED_PROXIES=172.30.88.1/32
```

For Compose, include `compose.external.yml` and set `AWG_PUBLIC_ORIGIN` and `AWG_TRUSTED_PROXIES` in `.env`. Trust the proxy source address that the container actually sees. With the default bridge and a proxy running on the host, this is usually the bridge gateway; verify the address rather than trusting a broader range.

Example for Caddy running **on the host**:

```caddyfile
panel.example.com {
    header Strict-Transport-Security "max-age=31536000"
    reverse_proxy 127.0.0.1:8881
}
```

DNS, certificates, and Caddy configuration and reloads remain the operator’s responsibility. The example above assumes Caddy runs on the host. If it runs in another container, `127.0.0.1` refers to that container, so configure its network and upstream address accordingly.

At the interactive prompt, you can enter `panel.example.com` or `panel.example.com:8443`. The installer adds `https://` if needed and removes a trailing `/`. In configuration files and environment variables, include `https://` and omit the path and trailing `/`.

## First sign-in

For an installer deployment:

```sh
sudo docker compose -f /opt/awg-panel/docker-compose.yml exec -T panel ./awg-panel --bootstrap
```

For direct Compose, run `docker compose exec -T panel ./awg-panel --bootstrap` from the working directory. The output contains a profile with a private key and a `vpn://` link. Save them privately, import into a compatible client, and connect to the VPN.

Once a home device is connected, open `http://10.8.0.1:8881` or the panel port you chose during installation. The initial username is `admin`. If you configured an external HTTPS address, you can use it without connecting to the VPN. Continue with [accounts and devices](accounts.md).

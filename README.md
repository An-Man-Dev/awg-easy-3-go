<p align="center"><img src="web/favicon.svg" width="96" height="96" alt="AWG Panel logo"></p>

# AWG Panel

**English** · [Русский](README.ru.md)

A lightweight, self-hosted web panel for **AmneziaWG 3**, written in Go with SQLite. Manage devices, user accounts and VPN settings from your browser.

- Separate administrator and user accounts, with optional two-factor authentication.
- Home devices share a network; guest devices get internet access only.
- Connection links, QR codes and configuration files, with optional client private-key storage.
- Encrypted configuration export, with full or selective import for restoration or moving to another server.

Already running AWG Panel? Check [data compatibility](docs/en/operations.md#updates) before upgrading.

## Quick start

You need a Linux server with root access, **Docker Engine and Docker Compose v2**, Git and `/dev/net/tun`. The installer also uses standard Linux tools, including Bash and `ip`. Allow inbound **UDP 51820** in your server/provider firewall, or the VPN port you choose.

### 1. Install

```sh
git clone --branch main --single-branch https://github.com/An-Man-Dev/awg-easy-3-go.git /tmp/awg-panel-src
cd /tmp/awg-panel-src
sudo ./install.sh
cd /
```

Enter your server's public IP or VPN hostname. For a simple setup, keep the default ports and answer **No** to external panel access. Choose an administrator password, or leave it blank to generate one.

The installer builds the image and installs the application in `/opt/awg-panel`. After a successful installation it removes the temporary `main` checkout, including any files you added. Keep your own files elsewhere.

### 2. Connect your first device

On the server, display the initial home-device profile:

```sh
sudo docker compose -f /opt/awg-panel/docker-compose.yml exec -T panel ./awg-panel --bootstrap
```

Import the printed `vpn://` connection link into **AmneziaVPN**, or copy the configuration into a client that supports the server's AmneziaWG 3 parameters. Enable the tunnel. This output contains private keys; keep it private.

### 3. Open the panel

With the VPN connected, open **http://10.8.0.1:8881** and sign in as **`admin`** using the password chosen during installation.

If you generated a password, read it on the server:

```sh
sudo cat /opt/awg-panel/admin-password
```

After signing in, change the initial password and delete `/opt/awg-panel/admin-password`. You can [set up two-factor authentication](docs/en/security.md) under **Two-factor**.

Use **My devices** for your own devices and **Accounts** to manage users and their devices.

## Documentation

[Installation](docs/en/installation.md) · [Configuration](docs/en/configuration.md) · [User guide](docs/en/index.md)

For contributors: [Architecture and development checks](docs/development.md).

## Intended use

This project is intended for lawful administration of your own networks or networks you are authorized to manage. Comply with applicable laws in your jurisdiction. Do not use it for unauthorized access, unlawful surveillance, or other illegal activities. The software is provided without warranty under the [MIT license](LICENSE).

## Credits and license

Inspired by [alexsemenovru/awg-easy-3](https://github.com/alexsemenovru/awg-easy-3), itself based on [JohnnyVBut/awg-easy](https://github.com/JohnnyVBut/awg-easy). This is an independent Go implementation and a non-commercial hobby project, not affiliated with or endorsed by Amnezia.

Original project code: [MIT](LICENSE). Dependencies retain their own licenses; see [third-party notices](THIRD_PARTY_NOTICES.md).

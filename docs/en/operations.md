# Operations

[Guide](index.md) · [Русский](../ru/operations.md)

The commands in this section assume an installation in `/opt/awg-panel`. For direct Compose, run them from your clone directory with the same `-f` files used to start the application.

## Status and logs

```sh
cd /opt/awg-panel
sudo docker compose ps
sudo docker compose exec -T panel ./awg-panel --healthcheck
sudo docker compose logs --tail=100 panel
```

Healthcheck verifies the local panel process and networking inside the container. To check internet reachability and client compatibility, connect to the VPN separately. The container is configured to restart automatically if the application stops.

Before sharing logs, check for profiles, addresses, or other private data. The output of `--bootstrap` contains private keys and should not be included in a public report.

The superadministrator can see network application status: `applying`, `applied`, `error`, or `unknown`. An `applied` status confirms that configuration was applied inside the container, but not that the server is reachable from outside. If the panel becomes unavailable, its last successful status is no longer treated as current.

You can reapply the saved configuration when needed. This requires confirmation and does not rotate keys, though VPN connections may briefly drop.

The activity log holds up to 10,000 events, including at most 1,000 failed sign-in records. Each page shows 100 entries. Failures of the same type for the same account within a single UTC minute share one counter, even if other events occur between attempts.

For global settings, the log records the names of changed fields without secret values. A save event confirms a database change. Check network application status separately.

## Updates

Check compatibility before upgrading from a development build. The first public release uses SQLite schema **10** and accepts only **v3** archives. If the schema is unsupported, the panel stops and leaves the database in place.

Replacing the image does not convert a database from schema 9 to 10. Changing only `PRAGMA user_version` is also insufficient: the database structure must match the declared version.

For an older installation, first replace `/opt/awg-panel/install.sh` with the script from the intended repository revision: the old installer does not gain these checks or rollback behavior until it is replaced. Then, for a compatible update:

```sh
sudo /opt/awg-panel/install.sh --update
```

The update uses the installed `install.conf`, downloads `main`, rebuilds the image and web resources, then recreates the container and waits for a successful healthcheck. Data remains in `/opt/awg-panel/data`. Host-wide Docker cleanup requires `--prune-docker`. Confirm HTTP publication outside loopback with `--allow-insecure-http` on each run.

To verify the revision, add `--expect-commit` followed by the full 40-character lowercase commit SHA obtained from a trusted source to the `--update` command. If the tip of `main` differs, the update stops before building. By default the installer trusts the current `main` branch over HTTPS. It does not verify author signatures.

Before switching versions, the candidate image checks the existing database read-only. An incompatible schema stops the update before the installed configuration changes. Each image gets a separate tag. If startup fails, the installer restores the previous Compose file, settings, initial password file and web resources, then starts the previous image. If recovery also fails, it reports where the saved installation files remain.

This rolls back installation components, not application state: no data backups are created and database changes are not undone. Previous tagged images are retained; remove unwanted versions after verifying the update. Recovery covers command failures and ordinary interruptions, but cannot run after a power loss or `SIGKILL`.

For direct Compose, check out the intended source revision and run the following command with your existing overlay files:

```sh
docker compose up -d --build --force-recreate --wait
```

The frontend files and server image must be from the same version. Docker automatically builds the browser-profile WebAssembly module and embeds it in the server binary.

For a custom build, run `sh scripts/build-client.sh` before building the server. You will need the Go version specified in `go.mod` or newer and a C compiler for the CGO SQLite driver.

Backups are managed by the operator. To make a filesystem copy, stop the application and copy the entire data directory along with deployment settings. Include SQLite and `totp.key`, or the separately configured TOTP key: without that key, stored TOTP secrets cannot be decrypted.

To transfer configuration through the panel instead, use an encrypted archive as described in [export and import](transfer.md).

## Offline address recovery

If an incorrect external panel address prevents sign-in, you can correct it while the application is stopped:

```sh
cd /opt/awg-panel
sudo docker compose stop panel
printf '%s\n' '{"vpnHost":"vpn.example.com","panelOrigin":"https://panel.example.com"}' |
  sudo docker compose run --rm -T --no-deps panel --set-addresses
sudo docker compose up -d --wait
```

Replace the example addresses in the JSON with your own. Setting `panelOrigin` to an empty string removes the saved external origin but does not change the published panel port. This command also leaves DNS and Caddy unchanged. TOTP recovery is covered in the [security guide](security.md).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Docker unavailable | Daemon status and access permissions; `sudo systemctl start docker` on systems providing that systemd service |
| Panel unavailable over VPN | Connected home device, correct panel port, active account; guest VPN devices cannot reach the panel |
| External panel loads but sign-in fails | Exact HTTPS origin, proxy source and trusted CIDR, `X-Forwarded-Proto`, Caddy and DNS configuration |
| UDP does not reach the server | Endpoint, Docker UDP publication, host/provider firewalls, DNS A/AAAA records |
| No IPv6 | Host public IPv6 and route, Compose IPv6 overlay, sysctls; application mode alone cannot provide upstream connectivity |
| QR import fails | Scan inside compatible AmneziaVPN; multipart QR needs every frame. Also try the link or `.conf` and check client support for the AWG parameters |
| Cannot download a profile again | Client private key is not stored; use your saved profile or Reissue |
| Browser generation cannot load | Browser WebAssembly/crypto support, matching frontend/backend versions, `/profile.wasm` and `/wasm_exec.js` availability |
| TOTP rejected | Server/phone time, a fresh unused code, attempt limits; recovery codes are for sign-in |
| Unsupported database / archive | The data format requires a compatible application version; changing the schema number manually does not make it compatible |
| Low memory/restarts | `docker stats`, container OOM state, configured limit; the limit covers both Go processes and tmpfs |

If both SSH and HTTPS are unavailable, check the machine, network, and service status with your provider first. The cause may be outside the application.

## Stopping and data

```sh
sudo docker compose stop panel
sudo docker compose up -d --wait
```

The command `docker compose down` stops containers and removes the project network. Adding `-v` also deletes named volumes, which hold the database and keys in a direct Compose installation. Omit this option for a normal restart.

Installer deployments store data in the mounted directory `/opt/awg-panel/data`, rather than the named volume used by the repository’s Compose configuration.

Updates require an initialized `data/panel.db`. If it is missing, check the data mount. If the first startup fails, keep `admin-password` and `install.conf` and retry the regular installation. The installer reuses the saved password even if the original configuration omitted it.

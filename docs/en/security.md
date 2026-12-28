# Keys and security

[Guide](index.md) · [Русский](../ru/security.md)

## Client key generation

Adding a device offers three choices:

| Choice | Availability | What the owner receives |
| --- | --- | --- |
| Generate on server | Either retention policy | Complete profile, link, and QR; the private key is saved only when retention is enabled |
| Generate in this browser | Retention disabled only | Locally generated complete profile, link, and QR; the server receives the public key |
| Use my public key | Either retention policy | A `.conf` template; replace `<YOUR_PRIVATE_KEY>` with your private key before import |

With **Use my public key**, supply only the public half of your key pair. The private key stays with you, so the panel provides a configuration template rather than a ready-to-use link or QR code. That private key will not enter the database, even when retention is enabled.

Browser generation requires WebAssembly support and access to a cryptographic random source. The embedded module uses the same profile-generation code as the server, but keeps the private key in page memory. It is not sent to the server or written to localStorage or sessionStorage.

Save a one-time profile before leaving the page, signing out, or reaching the five-minute expiry. Reloading the page cannot restore the key. If the profile is lost and its key is not stored on the server, reissue the device; this invalidates the old profile.

## Retention policy

The superadministrator controls retention in **Client keys**. Disabling it affects new and reissued profiles, while existing keys remain in the database. The panel offers a separate operation to delete those keys after retention has been disabled.

Deleting saved keys leaves existing client VPN profiles working, but removes the ability to download their complete configuration from the server again. Re-enabling retention will not recover deleted keys. This setting applies to client private keys; the server private key and preshared keys required by the protocol are retained.

A link, QR code, or `.conf` file containing a private key grants VPN access. Share it privately with the device owner. Downloading a saved profile again through **Connect** requires confirmation.

## TOTP

Enrollment is optional for all roles:

1. Open **Two-factor**, enter your current password, and start setup.
2. Add the secret to an authenticator using the QR code or manual entry.
3. Enter a six-digit code to enable the second factor.
4. Save the one-time recovery codes separately from your authenticator device.

Once TOTP is enabled, sign-in requires your password and an authenticator code. An unused recovery code can replace the authenticator code at sign-in, but you still need your password. Setup and recovery-code display are time-limited, so save the recovery codes when they are issued.

## Action confirmation

Sensitive actions by signed-in users require fresh confirmation:

- without 2FA: the current password;
- with 2FA: **only a six-digit TOTP code**; no password is required.

Confirmation is required to retrieve saved profiles, export or import configuration, change passwords, and manage TOTP. It also covers account and session management, address and key-policy changes, key deletion, device changes, removal and reissuance, and reapplying network configuration.

Changing DNS servers or `AllowedIPs` routes requires one confirmation for the entire form. You can change just the server name, MTU, or keepalive interval without confirming. Creating a device also requires no additional confirmation.

Confirmation authorizes only the current request. The general confirmation form expires after two minutes; start the action again if it expires.

Once accepted, a TOTP code cannot be reused, even if the operation itself is later rejected. Wait for a new code after sign-in or another confirmation. Recovery codes can be used to sign in, but cannot replace TOTP when confirming an action.

Frequent attempts are rate-limited. If a fresh TOTP code is rejected, check the time on the server and phone; retrying an already used code will not work.

## Lost authenticator

If you lose your authenticator, you can sign in with your password and a recovery code. Sensitive actions still require TOTP, so you may need a second-factor reset before continuing to manage the account.

Administrators can reset TOTP for their users, and the superadministrator can reset TOTP for any account. The acting administrator supplies their own confirmation. A reset removes the selected account’s TOTP and recovery codes and ends its web sessions, while leaving its password and VPN profiles intact.

Server owners can perform an offline reset. For an installer deployment:

```sh
cd /opt/awg-panel
sudo docker compose stop panel
sudo docker compose run --rm -T --no-deps panel --reset-totp admin
sudo docker compose up -d --wait
```

Use the current username instead of `admin` if it has changed. For direct Compose, run the commands from its directory with the same overlay files. The application must be stopped, since it holds the database lock while running. Afterwards, sign in with the existing password and enroll a new authenticator.

The `admin-password` file is used for initial setup and does not reset credentials in an existing database. To recover the superadministrator password, stop the panel and supply the new password on standard input. These Bash commands preserve TOTP settings and leave the initial password file unchanged.

```bash
cd /opt/awg-panel
sudo docker compose stop panel
IFS= read -rs -p 'New password (12–256 bytes) ' panel_password
printf '\n'
printf '%s' "$panel_password" | sudo docker compose run --rm -T --no-deps panel --reset-admin-password
unset panel_password
sudo docker compose up -d --wait
```


## Sessions and audit log

Panel sessions last 12 hours. Each account can have up to eight sessions; another sign-in replaces the oldest. Signing in with a valid session cookie replaces that browser’s own session. The global limit is 128 sessions. The panel reserves one slot for the superadministrator, including during second-factor verification. Other accounts’ sessions stay active.

External sign-ins, direct VPN sign-ins and actions in authenticated sessions have separate attempt limits. External IPv6 clients share a counter per `/64`. VPN devices have individual counters. Second-factor challenges remain bound to the full IP address.

The log holds up to 10,000 events, including at most 1,000 failed sign-in records. Failures of the same type for the same account within a UTC minute share one counter even when other events occur between them.

The superadministrator can view settings changes, successful sign-ins, failed password and second-factor checks, and saved profiles and archives prepared for download. Unknown usernames are recorded as `anonymous`, without retaining the submitted text. Events never contain passwords, codes, tokens or profile contents. An export event means the application authorized and prepared the download; it does not prove that the browser received the complete file.

Exclude `X-Action-Password-Base64`, `X-Action-Password`, `X-Action-TOTP` and request bodies containing credentials from reverse proxy logs. Base64 preserves password characters in transit without encrypting them. If the audit log cannot be written, the panel withholds new sessions, saved profiles and archives.

**IPv4-only profile** means that the profile routes only IPv4. On devices with IPv6, some traffic may use the regular connection. If needed, enable and verify blocking of non-VPN traffic on the device. The panel cannot enforce network restrictions on the client OS.

# Export and import

[Guide](index.md) · [Русский](../ru/transfer.md)

## Included data

The superadministrator can use **Export / import** to transfer application settings, server keys and the AWG profile, accounts with quotas and passwords, TOTP settings and recovery codes, devices, and their required keys.

Client private keys are optional: choose whether to include them when exporting. Only keys still stored on the server can be included; export cannot recover missing keys.

Archives are always encrypted, as they contain secrets even when client private keys are excluded. Choose a separate archive password of 12–256 bytes or a Base64 key that decodes to 32 bytes. This protects the archive and is separate from your VPN keys and action confirmation.

Import requires the same password or key. The application does not keep it, so store it separately from the archive.

Web sessions, the activity log, and device connection history are not included. OS, Docker, Caddy, DNS, and firewall configuration also remain outside the archive and must be prepared separately on the new server.

The panel writes v3 archives up to 64 MiB. Older panels cannot open v3 archives. Update the destination before moving your configuration.

Temporary storage uses the panel data volume (`/data` in the container). Leave room for the archive, SQLite updates and the transaction journal. The panel encrypts temporary data before writing it. Uploads get an extra one-time key, even if a plain file is selected by mistake. Storage is released when the request ends. The archive password travels separately in the same request. Use a protected connection and disable request body logging on the reverse proxy.

The browser sends the selected file again for preview and confirmation. For large archives, configure the proxy to accept requests up to 66 MiB including import options.

## Moving to another server

1. Export from the old server, choosing whether to include client private keys and how to encrypt the archive. Confirm with your password or TOTP.
2. Install a compatible panel version on the new server. Configure published ports, external panel access, and matching network settings.
3. Open the new server's **external panel** and select full replacement. Import is not available over a VPN connection because replacing configuration may disconnect it.
4. Upload the archive, enter its decryption password/key, and confirm the action using your destination account credentials. Review the preview, then explicitly confirm replacement.
5. Sign in using the login, password, and second factor from the archive. Old web sessions are revoked.
6. Switch A/AAAA records and check connectivity. Clients using an IP instead of a domain need manual Endpoint changes. Client DNS caching may require reconnecting.

For a full transfer, both servers must use the same protocol, VPN UDP port, panel port, VPN subnets, and IPv6 mode. The panel checks these requirements before importing. Keeping server and device keys allows existing client profiles to remain in use; changes to keys, AWG parameters, or addresses may require profile updates.

During the switch, avoid having two servers with the same VPN identity serve the same endpoint simultaneously.

You can also import a complete configuration into a panel that is already in use. Full replacement replaces its accounts, devices, settings, and credentials with the archive contents and preserves the local activity log. The destination superadministrator password becomes the password saved in the archive.

If client private keys were excluded, full replacement will not preserve them on the destination. Installed client profiles may still work if the keys and connection settings remain compatible, but the server will no longer be able to export those complete profiles.

## Selective import

For a partial transfer, choose selective import, upload the archive, and decrypt it. Select the settings, accounts, and devices to bring across; the destination’s remaining data is preserved.

| Selection | Effect |
| --- | --- |
| Settings | Select individual fields: name, DNS, MTU, keepalive, routes, addresses, key policy, server keys, AWG profile |
| Account: add | Create an account; importing its password is required |
| Account: replace | Replace a target with the same role; import quota/account data, with password and TOTP selected separately |
| Account: map | Map ownership/hierarchy to an existing account with the same role without changing its data or quota |
| Device: add / replace | Add a device or replace a target; choose a free VPN address if needed |

Passwords and TOTP are separate selections. Leave them unselected to keep the account’s current credentials. Selecting TOTP replaces both the second-factor settings and recovery codes; if the archived account has no TOTP, this disables it on the destination.

When the account ID and TOTP secret match, the panel keeps the newer TOTP counter and only recovery codes valid in both copies. When replacing an account with a different ID, deselect TOTP if the archive contains recovery codes. Those codes are bound to the source ID. A new server or a different secret cannot establish which codes were spent since export. Regenerate them after migration.

The limit of 4,096 accounts includes the superadministrator. Export / import shows a warning at 90% usage. Selective imports check the resulting account count. Archive size does not restrict account suspension or note edits.


A stored client private key is preserved if it matches the imported public key. If the public key changes and the matching private key is absent from the archive, the panel requires separate permission to discard the incompatible stored key.

Device owners and managing administrators must exist on the destination. If they do not, select them for import or map them to existing accounts with the same role. The panel does not do this automatically.

Resolve a username conflict by renaming the imported account or mapping it to an existing one. If a device address or public key is already in use, choose another address, an appropriate device to replace, or skip the entry.

Importing devices, server keys, or the AWG profile requires matching network settings. Transfers limited to accounts or individual non-network settings do not require fully matching deployments. Changes to server keys or the AWG profile affect all devices, including those you have not selected.

The panel rejects a selective import if it would increase the device count beyond the resulting quota. Import the owner’s quota with the account, raise the limit beforehand, or select fewer devices. A full transfer can restore a saved state above a previously lowered quota without disabling devices.

## Confirmation and failures

A preview is valid for five minutes and is tied to the archive, selected data, your session, and the panel’s current state. Generate a new preview if any of these change or the preview expires.

Every successful import ends all web sessions. Selective import preserves the local activity log but does not add history from the source server.

The panel reports a successful import only after saving the data and applying the network configuration. If an error occurs, it attempts to restore the previous database and network state. If the write outcome is uncertain, the application stops and restarts.

VPN connections may briefly drop during the transfer. If a request returns no response, inspect the panel’s state before retrying: repeating the import could replace data that was already applied.

An exported archive can be used to restore configuration, but the application does not run scheduled backups. The operator is responsible for retaining both the archive and its decryption password or key.

# Accounts and devices

[Guide](index.md) · [Русский](../ru/accounts.md)

Each device belongs to an account and has its own VPN profile. You can manage a user's connections individually: disabling one device leaves the others connected.

## Roles and access

Installation creates a superadministrator account with the username `admin`. This account manages all users and devices, appoints administrators, and controls server settings. Administrators manage only their own users and cannot change global settings.

| Role | Access |
| --- | --- |
| Superadministrator | All accounts and devices, administrator creation, server settings, quotas, configuration transfer, and the activity log |
| Administrator | Their own devices, plus creation and management of their users and those users' devices |
| User | Their own devices, password, and two-factor authentication |

**My devices** shows only the current account's devices, including when signed in as the superadministrator. To manage another user's devices, open **Accounts → account → Devices**. You must have permission to manage that account.

Roles are assigned when accounts are created. An existing user cannot currently be promoted to administrator, or vice versa. There is one superadministrator; account management does not allow creating another, deleting it, or blocking it.

## Creating a user

Open **Accounts → Add account** and enter a username and initial password. The superadministrator also selects the role and, for a user, the administrator responsible for the account. Users created by an administrator are assigned to that administrator automatically.

- Usernames must be 1–64 characters long and may contain lowercase Latin letters, digits, dots, underscores, and hyphens. The first character must be a letter or digit.
- Passwords must be 12–256 bytes long. Latin letters, digits, and common punctuation each take one byte; other characters may take more.

Use **Administrator note** for a name, contact details, or other information about the account. Only the managing administrator and superadministrator can see the note, not the user. The limit is 2000 UTF-8 bytes.

Creating an account requires [confirmation with a password or TOTP code](security.md).

### Assigning a different administrator

The superadministrator can assign a user to another administrator. The new administrator receives the note and permission to manage the user's devices; the previous administrator loses access to the account.

The user's password and VPN profiles are preserved. Affected web sessions end, so the user will need to sign in again.

## Device quotas

Administrators and users can each create **10 devices of their own** by default. A user's devices do not count towards their administrator's personal quota.

Only the superadministrator can change these limits, from 0 to 253. A limit of 0 prevents new devices from being added. The superadministrator has no personal quota, though the server's address pool supports no more than 253 devices in total.

Every device counts, including home, guest, disabled, and blocked devices. Delete a device to free a slot; reissuing an existing profile does not use another slot.

Lowering a quota does not delete or disable existing devices. If the current count exceeds the new limit, additions remain blocked until the count falls below it. Quotas are preserved with accounts during [configuration transfer](transfer.md).

## Home and Guest

**Home** provides access to the shared VPN network and the panel. Home devices belonging to different owners are not isolated from one another. Web permissions still depend on the signed-in account, not on the owner of the device used to access the panel.

**Guest** provides internet access only. It cannot reach the panel or internal resources through the VPN. Guest is a device type, not an account role.

Users can create both home and guest devices. The panel prevents changes that would remove the last home VPN access path: at least one home device must remain enabled under an active account.

## Managing devices

**Disable** temporarily suspends VPN access. Once the device is enabled again, its existing profile works as before. **Remove** deletes the device from the panel and revokes its VPN access.

**Reissue** replaces the keys while keeping the device itself. The old profile stops working, and the new one must be saved and installed on the client. Use this when a profile is lost or a key may have been compromised.

If reissuing would disconnect the VPN connection you are using before the new profile can be delivered, the panel rejects the operation. Use another home device or the panel's external HTTPS address instead.

Whether you can download a profile again depends on whether its private key is stored. See [keys and security](security.md) for generation and storage options.

## Blocking and deleting accounts

Blocking an account prevents panel sign-in and disables VPN access for its devices. Blocking an administrator also blocks the users assigned to that administrator.

Unblocking restores access only for devices that were previously enabled. Devices separately turned off with **Disable** remain off. To end web sessions without interrupting VPN access, use **Sign out sessions**.

Before deleting an account, delete its devices and assign any users it manages to another administrator. You cannot block or delete your own account through the management form.

## Passwords and two-factor authentication

Administrators can reset passwords or TOTP for their users; the superadministrator can do so for other accounts. The acting administrator confirms the operation with their own password or TOTP code. The affected user's credentials are not required.

Use **Password** and **Two-factor** to manage your own account. The ordinary account management form cannot reset the superadministrator's password. Second-factor recovery options are described in the [security guide](security.md).

## Connection status

**Online** means the server received a VPN handshake from the device within the last three minutes. This confirms recent contact, but does not guarantee that websites or applications are reachable from the client.

**Last online** shows the last known connection time, while **Never connected** means the panel has not yet observed a connection from that device. If the information cannot be retrieved, the panel shows **Status unavailable**; the connection state is unknown.

Times use your browser's time zone. Disabled and blocked devices are marked separately. Connection history is stored locally and is not included in configuration exports, so it starts afresh after a move to another server.

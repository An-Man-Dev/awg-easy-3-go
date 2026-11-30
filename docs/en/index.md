# AWG Panel guide

**English** · [Русский](../ru/index.md) · [Quick start](../../README.md)

Start with [installation](installation.md) if the panel is not running yet. The accounts and security guides cover everyday use; the configuration reference and operations guide cover server setup and maintenance.

| Task | Guide |
| --- | --- |
| Install using the installer or Compose; add HTTPS | [Installation](installation.md) |
| Look up options, understand configuration precedence, change domains | [Configuration](configuration.md) |
| Add accounts and devices; set quotas | [Accounts and devices](accounts.md) |
| Choose key generation, enable TOTP, recover access | [Keys and security](security.md) |
| Move a server or import selected data | [Export and import](transfer.md) |
| Update, inspect status, troubleshoot | [Operations](operations.md) |

These guides describe the current project branch. During pre-alpha, database and archive compatibility between development versions is not guaranteed. The current database schema is **10**, and the archive payload format is **2**. Unsupported database schemas are neither upgraded nor reset automatically.

The panel is designed for AmneziaWG 3; it does not include classic WireGuard or 3proxy. Clients must support the protocol parameters in use, so check compatibility rather than relying on the application name alone.

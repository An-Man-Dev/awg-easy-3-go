# Working on AWG Panel

This guide describes the current implementation and the behavior that changes must preserve. Start with the package map, then read the operation you intend to change. User-facing setup and operation are covered in the [English](en/index.md) and [Russian](ru/index.md) guides.

## Finding the code

| Area | Entry point and responsibility |
| --- | --- |
| Process lifecycle | [`cmd/awg-panel/main.go`](../cmd/awg-panel/main.go): startup, recovery commands, listeners, network worker and shutdown |
| Deployment settings | [`internal/config`](../internal/config): environment, initial values and origin validation |
| VPN data | [`internal/model`](../internal/model): state, devices, addresses, settings and validation |
| Credentials | [`internal/auth`](../internal/auth): password hashing and TOTP primitives |
| Persistence | [`internal/store`](../internal/store): SQLite transactions, accounts, credentials, audit and observations |
| Atomic files | [`internal/atomicfile`](../internal/atomicfile): synced replacement and exclusive creation, independent of SQLite |
| Application operations | [`internal/service`](../internal/service): device/account operations and coordination between durable state and the network |
| Network | [`internal/network`](../internal/network): route detection, AWG commands, nftables policy and reconciliation |
| HTTP | [`internal/httpapi`](../internal/httpapi): request security, sessions, confirmation, handlers and static assets |
| Client profiles | [`internal/artifact`](../internal/artifact): configuration, links and QR payloads |
| Browser profile generator | [`cmd/client-profile`](../cmd/client-profile) and [`internal/clientassets`](../internal/clientassets): WebAssembly entry point and embedded assets |
| Configuration transfer | [`internal/portable`](../internal/portable): encrypted archives, validation and selective merge; persistence and network application remain in store/service |
| Browser UI | [`web/app.js`](../web/app.js) composes the sections in [`web/modules`](../web/modules); [`web/index.html`](../web/index.html) and [`web/styles.css`](../web/styles.css) define markup and presentation |

HTTP handlers call the service layer, which owns application state and coordinates storage and networking. For example, `Service.ChangeAccount` checks the account hierarchy and builds the store update. Permission checks use methods on `store.Account`. Persistence, networking and application status share the file operations in `internal/atomicfile`.

## State and synchronization

`service.New` loads durable state and initializes failure notification without applying host networking. The process owns the store lifetime and startup/shutdown; the service owns runtime network mutation. `Configuration` returns an independent copy without the bootstrap password, and `Failures` exposes a receive-only channel. HTTP test fixtures retain their own store handle and reload the service after fixture writes; production code has no test-only state setter.

SQLite is the durable source of configuration. `Service.state` is the in-memory state used for network operations. Client-profile results and imported runtime state detach mutable maps, slices and settings from their previous owner. HTTP maintains a configuration copy for origins and listener-related checks. Address changes and imports must keep these views consistent before allowing another authenticated request.

| Lock or gate | Current purpose |
| --- | --- |
| `API.configMu` | Exclusive for transfers, account/security mutations and address changes. Shared for other requests. Login and password changes release this lock during credential preparation and repeat admission checks before publishing results |
| `accessState.mu` | Protects in-memory sessions, login challenges, enrollments, import tickets and rate-limit state |
| `Service.mu` | Serializes state changes, network application and state-dependent reads |
| `Service.applicationMu` | Protects the displayed network application status and its failure timestamp |
| SQLite transaction | Keeps related persistent writes and their audit records together |
| Login, password and transfer gates | Bound external sign-ins, direct VPN sign-ins, password changes and transfers independently |

Password verification runs outside `Service.mu`. Before acting on the result, the service reacquires the lock and checks account status, revision, factor state and password hash. For a password change with TOTP, the store rejects invalid codes before hashing the new password and counts each failed attempt. A valid code is checked again and consumed in the password update transaction. HTTP rechecks the session and CSRF token before committing and revokes sessions under the same exclusive lock.

The HTTP configuration lock is an outer lock. Service methods can acquire `applicationMu` while holding `Service.mu`; do not introduce a reverse acquisition path. Session validation currently acquires `Service.mu` while holding `accessState.mu`. Keep that order: service code must not call back into HTTP or acquire the access-state lock. Other handlers release the access-state lock before credential operations. This is a description of existing ownership, not a proof that every interleaving is safe.

HTTP serialization deliberately covers the interval between a credential/state change and session revocation. Service methods check current permissions and serialize business operations, while the transport controls admission to its own sessions. A new transport must implement that complete contract; a call to a service method alone does not admit or revoke a session.

`accessState` owns sessions, login challenges, TOTP enrollments, import tickets and rate limits. Revoking a session removes its pending enrollment and import ticket. Account revocation also removes login challenges; a full revocation preserves attempt counters. These objects are process-local and are never exported.

Network application can continue after an HTTP request is cancelled: mutation paths use bounded contexts derived with `context.WithoutCancel`. Restoring request cancellation indiscriminately could leave committed configuration unapplied. Keep timeouts and recovery behavior explicit.

## Persistence and network application

SQLite schema 10 is the baseline for the first public release. Future schema changes need a versioned migration and tests that open existing state and preserve its data. Archive format v3 has its own version and validation rules. Check both upgrade paths when changing persisted fields.

There are two deliberately different sequences:

| Operation | Sequence | Failure behavior |
| --- | --- | --- |
| Ordinary device change | Validate → commit state and audit → update memory → apply network | A save failure stops the service; an apply failure after saving causes restart so startup can apply durable state |
| Account mutation | Validate rights and resulting home access → commit account → reload derived blocking → apply if blocking changed | Failure after committing requires recovery from durable state; HTTP revokes affected sessions before releasing its configuration lock |
| Full/selective import | Validate preview and fingerprint → prepare network addresses → write inside a transaction → apply network → commit → publish memory/configuration | Before commit, an application error rolls back data and triggers network restoration; an uncertain commit or failed restoration stops the service |

The implementation is in `service/service.go`, `service/accounts.go`, `service/transfer.go` and `store/transfer.go`. Address updates have their own coordination in `service/addresses.go` and `httpapi/addresses.go`.

Selective merging starts in `portable.Merge`. Its local `mergeState` runs settings, account mapping/replacement, devices, then final identity/quota validation. The phase files are `merge_settings.go`, `merge_accounts.go`, `merge_devices.go` and `merge_validation.go`. Account mapping must finish before assigning device owners; final validation sees the combined result. A merge creates a preview only and never writes to SQLite.

`store.importSnapshot` owns the single transaction, fingerprint check, network callback, rollback and commit. Helpers in `import_write.go` perform SQL writes within that transaction: reset the destination when needed, write managers before their users, preserve unselected credentials, then save state/settings and audit. Helpers must not open another transaction or apply networking.

The network package separates discovery (`discovery.go`, `addresses.go`), command execution (`command.go`, `interface.go`), application (`apply.go`), firewall rendering (`policy.go`), installation/fingerprinting (`firewall.go`) and reconciliation (`health.go`). Rendering is deterministic and does not mutate prepared addresses. `Apply` keeps the interface down until both firewall policy and AWG configuration have been installed; do not activate it early when rearranging these steps.

Do not replace these paths with a generic “save and apply” helper unless it preserves their different recovery contracts. In particular:

- A successful database write is not evidence that the network configuration was applied.
- An uncertain commit must not be handled by continuing with the previous in-memory snapshot.
- A stale import preview must not overwrite intervening changes.
- Audit records belong to the same transaction as the changes they describe.
- Observation history is operational data, not transferable configuration.

## Request security

Read `httpapi.ServeHTTP` in `routes.go` before adding an endpoint. Its current sequence includes the transfer gate, configuration lock, security headers, network access checks, origin checks, authentication, session transport checks, CSRF, role restrictions and action confirmation before dispatch.

Transport policy is defined in `policy.go`: configuration locking, the transfer gate, global role restrictions and generic action confirmation. Credential/transfer handlers retain their transactional verification. Add a route in `routes.go`, review its policy in `policy.go`, and check its object-level authorization in the handler/service. Check method and path together; protection must not depend on whether a button is visible.

| Operation | Required behavior |
| --- | --- |
| Login and second-factor challenge | No authenticated session required; rate limits and origin checks still apply |
| Saved profile download, including GET | Access to that device, CSRF and fresh action confirmation |
| General sensitive mutation | Authenticated scope, CSRF and password confirmation, or TOTP alone when enabled |
| Password, TOTP and transfer operations | Their own verification flow; some consume TOTP within the operation's store transaction |
| Ordinary device creation/profile defaults | Existing authentication, scope and CSRF checks; no added fresh confirmation |

`service.Security` owns password checks, second-factor enrollment and verification, credential changes and administrative reset authorization. It shares the service mutation lock with account editing and returns an `Identity` without password hashes. HTTP owns cookies, pending challenges, rate limiting and session admission/revocation. Credential mutations validate a proof in the service and consume TOTP within the store transaction; generic confirmation consumes its code before dispatch.

Do not consume the same TOTP twice by adding generic confirmation to a handler that already verifies it. Recovery codes are for login, not sensitive-action confirmation. Preserve the existing 428 confirmation exchange with the frontend.

Administrators manage only their assigned users and permitted devices. Superadministrator-only settings remain restricted on the server. An account block affects both web access and inherited VPN access; unblocking must not turn on devices that were individually disabled. Home devices share a network, while guest devices cannot reach the panel through VPN. Mutations must preserve an enabled home device under an active account.

## Administrative operation boundary

Administrative mutations and archive operations require an explicit actor ID. The service reads the actor's current role and active status under its mutation lock before reading protected data, validating the requested change or starting network work. Administrative settings, addresses, key-policy and network-status reads use the corresponding `For(actor)` methods. `SessionPreferencesFor` exposes only the server name and retention flag to other active roles; it does not expose complete settings.

HTTP authenticates the actor, checks origin/CSRF, rate-limits attempts and requires fresh confirmation where applicable. Its configuration lock covers session admission, mutations and session revocation. These are transport responsibilities: another transport must provide the same admission/revocation guarantee and cannot treat an actor ID as proof of authentication. The service owns scope and business rules; it does not own HTTP cookies or session maps. Trusted process lifecycle operations remain available for startup, health and local bootstrap.

`PUT /api/settings` requires fresh confirmation only when DNS or AllowedIPs change. The handler compares the submitted lists with the saved revision before asking for proof. The service rechecks the revision under its lock when saving. Keep both checks so stale submissions cannot overwrite concurrent changes or consume a code for an already outdated form.

## Device reads and export ownership

User-facing profile reads use `Service.ExportFor(actor, deviceID)`. Ownership, saved-key availability, profile rendering and response metadata are read under the same service lock. A prior `CanAccessDevice` check is only an early response check; it does not authorize a later export. `AccountsFor` and `ListFor` likewise keep account scope and returned data under that same mutex.

`ExportSnapshot` and `Export` remain trusted process-level operations for local bootstrap tools. They must not be used by a user-facing transport. HTTP still owns authentication, CSRF, fresh confirmation and the interval between a credential change and session revocation. An actor-aware service read does not replace those transport protections.

## Application errors and account commands

`service.Failure` describes expected input, lookup, conflict and availability failures using a deliberately public message. Pure archive validation uses `portable.ValidationError`. Database, OS and cryptographic primitive failures remain ordinary errors; do not convert their text into a public failure.

`httpapi.operationProblem` maps these categories and known sentinel errors to responses. Unknown errors return a generic 500, and service recovery/uncertain import commits return 503. Wrapped errors use the classified inner message rather than the wrapper text. A device-creation scope rejection keeps its existing 400 response; an inaccessible object lookup remains 404. Endpoint-level model validation and MFA-specific status handling remain explicit.

Account edits use `AccountChange`, which contains editable fields and an optional quota, rather than a database record. `ChangeAccount` holds the service lock while resolving defaults, validating scope, writing, reloading derived state and finding affected accounts. `AccountView` is the response type and has no credential-hash field.

`AccountChangeResult` carries the accounts whose sessions must be revoked. The HTTP handler applies revocation before releasing its exclusive configuration lock, even when a post-write failure requires revoking all access. Session admission is still owned by HTTP: another transport must provide the same synchronization. This boundary is not yet a transport-independent session system.

## Browser state and secrets

`app.js` owns the current session, the account list and the common UI helpers. It constructs section instances, connects their callbacks, calls `init()` once, and coordinates logout/page-exit cleanup. Modules do not import `app.js` or register handlers at import time. Their factories receive only the operations they need; editing state, timers and pending forms stay inside the section.

| Module | Responsibility |
| --- | --- |
| `api.js` | JSON requests, CSRF, confirmation retry and rejection of responses from an ended session |
| `navigation.js` | Current panel, parent navigation, close notifications and selected navigation item |
| `confirmation.js` | Temporary password/TOTP prompt and cancellation |
| `network-status.js` | Network status polling, request cancellation and reapply UI |
| `devices.js` | Device list, owner filtering, editor, issuance and profile/QR display |
| `local-profile.js` | Loading and reusing the WebAssembly profile generator |
| `accounts.js` | Account forms, management actions and audit display |
| `settings.js` | Export defaults and addresses, including revision state |
| `key-policy.js` | Retention policy and explicit stored-key deletion |
| `security.js` | Login, password changes, TOTP enrollment/recovery/reset and credential cleanup |
| `transfer.js` | Export/import forms, preview, selection and temporary archive material |

Cross-section actions are connected in `app.js`. For example, accounts receive a callback for opening a device owner's list, rather than importing or mutating the device module. The shared `ui` object contains rendering/navigation helpers, not application state.

Call `init()` once per application lifetime. `reset()`, `clear()` and `stop()` clear the corresponding section state or pending work; they do not unregister the page's permanent event handlers. Logout invalidates the session generation before clearing sections. Page exit also stops polling and clears profiles and credentials. Returning from the back/forward cache reloads the session and restarts the required work. A late HTTP response or confirmation from an invalidated session is rejected before it can update a section or resend a mutation.

Profile display, transfer, TOTP enrollment and action confirmation hold sensitive values. Preserve cleanup on close, logout and page exit, profile expiry, QR timer cleanup and invalidation after device identity changes. Browser-generated private keys must stay out of HTTP requests and persistent browser storage.

Static assets use an explicit allowlist in `static.go`. JavaScript modules use explicit `.js` imports, JavaScript MIME types, ETags and `no-cache` revalidation. Introducing JavaScript modules also requires updating asset serving and deployment, not just adding `import` statements. Keep CSP, JavaScript MIME types, WASM paths and cache behavior consistent. Do not copy private browser fixtures into the repository; make shareable tests generate their own credentials.

## Formatting frontend sources

Use the pinned Python formatters for JavaScript and CSS. They are development tools only; the application does not need Python packages to run. Create an environment outside the checkout and install the versions used by this project:

```sh
python3 -m venv /tmp/awg-format-venv
/tmp/awg-format-venv/bin/python -m pip install -r scripts/format-requirements.txt
/tmp/awg-format-venv/bin/python scripts/format_web.py
```

To check formatting without writing files:

```sh
/tmp/awg-format-venv/bin/python scripts/format_web.py --check
```

The script formats `.js` and `.css` files under `web/` with two-space indentation and a final newline. CSS selectors and declarations get separate lines. JavaScript lines are not forcibly wrapped to a fixed width; split complex expressions deliberately when refactoring them. Keep formatting-only changes separate from changes to behavior. HTML, SVG and generated WebAssembly assets are outside this command's scope. Use `gofmt` for Go files.

## Repository check command

The Dockerfile pins the Go and Alpine multi-platform image indexes. Review new digests when patches ship, update both stages for each image, rebuild, and rerun integration tests. CI runs `govulncheck` with the production SQLite build tag on the Go 1.27 patch line. A separate job scans the saved runtime image offline with Trivy and fails for high or critical findings. The AWG source stays at its pinned revision. Review the Go dependency overrides in the AWG build stage alongside panel dependencies and third-party notices.

Use Go from `go.mod`, a C compiler for SQLite, Python 3 and Node 22 or newer. Install the pinned formatting tools in a virtual environment:

```sh
python3 -m venv /tmp/awg-format-venv
/tmp/awg-format-venv/bin/python -m pip install -r scripts/format-requirements.txt
/tmp/awg-format-venv/bin/python scripts/check.py
```

The default command checks formatting, builds the browser WASM assets, runs the backend packages outside HTTP, compiles HTTP/CLI, runs `go vet`, Node module tests and the installer fixture with fake commands. `--full` also runs all HTTP and CLI tests; authentication tests make that mode slower. Use `--node-image node:22-alpine` to run Node from an already downloaded local Docker image with no network access. Neither mode deploys the application or runs VPN containers.

`.github/workflows/check.yml` runs the full command on pushes and pull requests with read-only repository permissions. Browser, Compose and actual VPN tests are separate because they require Docker or additional privileges. The workflow becomes active after it is committed and pushed.

## Choosing checks

Use existing tests for the behavior being changed. Add coverage for a missing guarantee, not for the exact structure of a new helper. Formatting-only changes do not need a full VPN run.

| Changed behavior | Existing checks to start with |
| --- | --- |
| Credential operations and temporary access state | `internal/service/security_test.go`, `internal/httpapi/access_state_test.go`, `mfa_test.go`, `password_test.go` |
| HTTP security and static files | `internal/httpapi/http_test.go`, `confirmation_test.go` |
| Ownership, notes, quotas, inherited blocking | Account/notes/quota tests in httpapi and store; `scripts/account_checks.py` through the integration runner |
| Password and TOTP | Password/MFA tests in auth, store and httpapi; `scripts/mfa_checks.py` through the runner |
| Key retention and browser/public-key issuance | Service client_keys/keys tests and HTTP keys tests; integration runner's `--keys-only` |
| Merge and import recovery | `internal/portable/selection_test.go`, `internal/store/transfer_test.go`, `internal/service/transfer_test.go` |
| Network policy and reconciliation | `internal/network` tests; Docker integration and `scripts/crash_checks.py` |
| Atomic files and full disks | `internal/atomicfile/atomic_test.go`, `disk_full_test.go`; inspect prerequisites before running privileged cases |

For Go builds, use the toolchain required by `go.mod` and a C compiler for SQLite. Generate embedded browser assets before testing packages that import them:

```sh
sh scripts/build-client.sh
go test ./internal/model ./internal/auth ./internal/artifact ./internal/portable
```

Run the affected service/store/HTTP packages separately. Use targeted `-race` checks when changing synchronization. Some authentication checks intentionally involve expensive password hashing or real TOTP windows; do not reduce production security parameters to speed them up.

The integration runner creates disposable Docker resources and needs Docker, Compose, network capabilities and a built runtime image. Inspect its options before selecting a suite:

```sh
python3 scripts/integration_test.py --help
```

`--accounts-only`, `--keys-only`, `--mfa-only` and `--transfer-only` select focused suites; `--ipv6` adds IPv6 coverage. A successful unit test run does not replace checking real AWG/nftables behavior after changing their coordination.

Frontend module checks use Node's built-in test runner (Node 22 or newer); there is no npm dependency install:

```sh
node --test tests/web/modules.test.mjs
```

The tests cover confirmation retry/cancellation, CSRF on profile export, expired sessions and polling cancellation. To exercise the assembled UI in Chromium with a synthetic API, use an existing local Docker image containing `chromium`:

```sh
python3 scripts/check_web.py --image YOUR_LOCAL_CHROMIUM_IMAGE
```

The browser container has no network access. The fixture copies web assets to a temporary directory, supplies synthetic responses, and checks navigation, owner filtering, section loading, confirmation, login and cleanup. It does not test real backend authentication, archive cryptography or VPN connectivity. It needs no private fixtures or server credentials.

When changing how the service coordinates concurrent operations, test the service directly as well as through HTTP. Run the integration suites below for changes that affect VPN configuration or imports.

## Disposable network integration

After changing transaction/network coordination, build the current source and run the local Docker suites:

```sh
docker build -t awg-panel:integration .
python3 scripts/check_compose.py
python3 scripts/integration_test.py --image awg-panel:integration
python3 scripts/integration_test.py --image awg-panel:integration --transfer-only
```

The integration runner creates temporary credentials, volumes, a bridge and VPN containers, then removes them. It requires Docker, `/dev/net/tun` and container network capabilities; it does not deploy to an external server. Keep it separate from the unprivileged repository checks. Run suites sequentially because they share test ports and subnets. Use `--ipv6` for the additional dual-stack scenario when changing IPv6 behavior. Disk-full tests likewise require an explicitly provisioned disposable filesystem through `AWG_TEST_FULL_FS`; never point that variable at ordinary application data.

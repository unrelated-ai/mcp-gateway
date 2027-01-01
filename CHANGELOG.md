# Changelog

## Gateway 1.2.7

- Updated the Linux CLI to zbus 6.12.0 for a security fix in the native keyring dependency.

## Gateway 1.2.6

- The migrator now uses Alpine’s patched SQLite library for dbmate and the updated SQLite command-line tool.

## Web UI 1.2.2

- Updated Alpine musl in the runtime image and minimatch in the lint toolchain.

## Gateway 1.2.5

- Updated the Linux CLI to use zbus 6.10.0 for a security fix affecting the native keyring backend.
- Updated Alpine musl in the Gateway, Operator and Migrator images.

## Gateway 1.2.4

- Restored macOS CLI builds by enabling the native Keychain backend. Linux builds retain the zbus security update.

## Gateway 1.2.3

- Updated the Linux CLI to use zbus 6.9.0 for a security fix. Existing credentials stay in the native keyring.

## Web UI 1.2.1

- Updated the Web UI runtime to Node.js 26.15.1 to include upstream security fixes.

## Gateway 1.2.2

- Updated rusty_paseto to 0.10.2 for a security fix.

## Gateway 1.2.1

- Updated the database migrator to Go 1.27.5 and golang.org/x/net 0.64.0 for security fixes.

## Gateway, Adapter, and Web UI 1.2.0

- Gateway and Adapter now share the same contract hashing code. Existing tool, resource, and prompt fingerprints stay compatible.
- Updated Rust dependencies to address three serde_json advisories and replaced withdrawn package versions. Updated BusyBox packages in the UI runtime and minimatch in the UI development tools.
- The profile editor now refreshes exposed names after tool changes. Enabling all visible rows in an explicit allowlist keeps it scoped to selected tools.
- Tool-call audit records now distinguish successful results, tool and RPC errors, accepted requests, and incomplete streams. Only confirmed success sets `ok`. The existing `err` count includes unconfirmed calls.
- For dispatched calls, `durationMs` measures time to a matching final result or RPC error. Calls without a final result have no completion latency. Metadata and Payload levels include the outcome, attempt count, transport and, when available, `firstResponseMs` (stream opening or buffered response, including retries).

## Gateway, Adapter, and Web UI 1.1.1

- Updated the Rust URL parser and Kubernetes client to address security advisories. Gateway session tokens remain compatible with 1.1.0. The Gateway now enables only the PASETO local-token support it uses, removing the affected Ed25519 dependency.
- Updated UI dependencies and patched the Windows development dependency `cross-spawn`.
- Rebuilt the migrator image with patched Alpine MariaDB client packages.

## Gateway, Adapter, and Web UI 1.1.0

- The Adapter and compact CLI proxy support opt-in MCP 2026-07-28 discovery, continuations, tasks, and subscriptions. Legacy initialization remains the default.
- Native subscriptions stay open after acknowledgement, catalog reads pick up changes without an active listener, and task handles track the upstream expiry. Each protocol resolves naming collisions within its own catalog.
- The Kubernetes operator now requires Kubernetes 1.33 or later. The standalone operator chart and operator-enabled stack enforce that minimum.
- Updated Rust, UI, and migrator dependencies, including RMCP 3.11.0, SQLx 0.9.1, and Next.js 16.4.6. The updated SQLite and RSA dependencies clear their RustSec advisories.

## Gateway 1.0.2, Web UI 1.0.2, and Adapter 1.0.3

- Updated RMCP to `3.8.0` and refreshed dependencies and toolchains.
- Fixed Rust and bundled npm dependency vulnerabilities.

## Gateway 1.0.1, Web UI 1.0.1, and Adapter 1.0.2

- Updated RMCP to `3.5.1` and refreshed Rust dependencies, including JSON Schema
  validation fixes and YAML parser updates.
- Updated Next.js to `16.4.2` and refreshed UI dependencies.
- Included security fixes for TLS, source maps, and the migrator's Go dependencies.
- Updated Helm packages and quickstart defaults to the patch releases.

Gateway, Operator, migrator, both CLIs, and Helm packages use `1.0.1`.
These releases require no new database migrations or configuration changes.

## Adapter 1.0.1

- Included CA certificates in the minimal Adapter image. HTTP and OpenAPI sources
  can now initialize their HTTP clients and verify HTTPS servers without mounting
  a certificate bundle separately.
- Added a packaged-image startup check for HTTP sources to catch missing runtime
  prerequisites before release.
- MCP clients now receive the Adapter's name and version instead of the SDK's
  default implementation metadata.

## 1.0.0

Gateway, Adapter, Web UI, Operator, migrator, both CLIs, and Helm packages now
share the `1.0.0` release version.

- Added OAuth resource-server support and the `unrelated` CLI for tool discovery,
  authenticated calls, and compact MCP access.
- Expanded MCP interoperability with native discovery, resource templates,
  subscriptions, continuations, and task routing while retaining legacy clients.
- Added resource and prompt policies, prompt aliases and argument defaults,
  profile connection checks, and controls for quotas and notification filters.
- Made profile audit policies effective, with tenant inheritance and improved
  audit browsing and pagination.
- Protected profile and source edits against concurrent changes, preserving
  unsaved drafts and providing conflict recovery.
- Improved managed deployment reconciliation and endpoint cleanup, and shared
  infrastructure image defaults across Compose and Helm.
- Updated RMCP to `3.5.0`, refreshed runtime dependencies, and retained outbound
  DNS rebinding protections.

Existing installations should follow the [v1 migration guide](docs/gateway/V1_UPGRADE.md)
for database migrations, authentication changes, and rollback requirements.
The PostgreSQL image remains on version 16; upgrading PostgreSQL is a separate step.

Release tags: `gateway-v1.0.0`, `adapter-v1.0.0`, and `ui-v1.0.0`.

## 2026-09-15

### Outbound HTTP security (Gateway `0.13.4`)

- Fixed DNS rebinding bypasses in HTTP/OpenAPI tool execution, OpenAPI spec and reference
  downloads, reachability probes, and upstream MCP requests by validating the actual
  connection resolver's complete address set.
- Isolated external and operator-managed upstream connection pools, checked redirect
  destinations, blocked private IPv4-mapped IPv6 addresses, and removed the OpenAPI
  fallback to an HTTP client without safety protections.
- Restricted outbound clients now ignore system proxy environment variables because a
  proxy can resolve destinations independently. Fully permissive policies retain proxy support.
- Updated Rustls to `0.23.45` for [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html).
- Updated the migrator's gRPC dependency to `1.83.2` for CVE-2026-84445.
- Added an isolated DNS regression suite that checks for internal requests, including
  when proxy environment variables are configured. No database migration is required.

Gateway, admin CLI, Operator, and migrator versions are `0.13.4`; Gateway,
Operator, and stack charts are `0.2.8`.

## 2026-09-08

### Protected OpenAPI sources (Gateway `0.13.3`, Web UI `0.9.2`)

- Fixed OpenAPI tool discovery for protected spec URLs by applying the source's
  configured authentication to spec downloads, including tenant secret references.
  Discovery failures now include the upstream HTTP status. Authenticated spec
  redirects are restricted to the same origin.
- Added authentication to the OpenAPI source wizard before spec preview, including
  tenant secret references. The same auth configuration is saved when creating the source.
- Thanks to [@markokosticdev](https://github.com/markokosticdev) for reports
  [#14](https://github.com/unrelated-ai/mcp-gateway/issues/14),
  [#15](https://github.com/unrelated-ai/mcp-gateway/issues/15), and
  [#16](https://github.com/unrelated-ai/mcp-gateway/issues/16).

Release tags: `gateway-v0.13.3` and `ui-v0.9.2`. Upgrade both Gateway and Web UI
for authenticated spec setup through the wizard. No database migration is required.
Gateway, admin CLI, Operator, and migrator versions are `0.13.3`; Gateway, Operator,
and stack charts are `0.2.7`, and the UI chart is `0.2.5`.

## 2026-09-07

### Security dependency updates (Gateway `0.13.2`, Web UI `0.9.1`)

- Updated the Rust dependency lockfile to patched `h2`, `event-listener`,
  `chacha20`, and `spin` releases.
- Updated Gateway and Operator images to install current Alpine security patches.
- Updated the migrator to Go `1.26.7` and dbmate `2.35.1`, with a checked-in Go
  dependency graph selecting patched cryptography, networking, text, and gRPC modules.
- Updated Next.js to `16.3.4`, Sharp to `0.35.4`, and affected UI tooling dependencies;
  removed obsolete overrides that forced vulnerable transitive versions.
- Updated release workflows to refresh runtime packages even when Docker build caches
  are available.
- Aligned Gateway, admin CLI, Operator, and migrator versions at `0.13.2`; Web UI is
  `0.9.1`. Updated Compose defaults and the corresponding Helm chart versions and image pins.

Release tags: `gateway-v0.13.2` and `ui-v0.9.1`. Gateway, Operator, and stack
charts are `0.2.6`; the UI chart is `0.2.4`. No database or configuration migration
is required. These releases retain the static API-key timing fix from `0.13.1`.

## 2026-09-06

### Gateway security update (`0.13.1`)

- Fixed a timing side-channel in Mode 1 static API-key authentication by comparing
  fixed-size SHA-256 digests in constant time across every configured key.
- Affects Mode 1 `static-api-keys` authentication in Gateway `0.8.0` through `0.13.0`.
  Mode 3 PostgreSQL-managed keys use a separate authentication path and are not affected
  by this comparison issue. Remote API-key recovery has not been demonstrated.
- Preserved credential formats, key identifiers, input normalization, and both existing
  Mode 1 request policies. No database migration or configuration change is required.
- Reported by Abdurazzoqov Javohir
  ([@abdurazzoqovjavohir700-dev](https://github.com/abdurazzoqovjavohir700-dev)).
- Advisory: [GHSA-pqhm-fgr7-6833](https://github.com/unrelated-ai/mcp-gateway/security/advisories/GHSA-pqhm-fgr7-6833).

Release tag: `gateway-v0.13.1`. Gateway, admin CLI, Operator, and migrator image versions
are `0.13.1`. Compose defaults and the Gateway, Operator, and stack Helm charts now use
these images; the three chart versions are `0.2.5`. Adapter and Web UI versions are unchanged.

## 2026-07-12

Release versions:

- Adapter: `0.13.0`
- Gateway: `0.13.0`
- Gateway admin CLI: `0.13.0`
- Gateway Operator: `0.13.0`
- Gateway migrator image: `0.13.0`
- Tenant-level Web UI: `0.9.0`
- Helm chart packages:
  - `unrelated-mcp-gateway`: `0.2.4`
  - `unrelated-mcp-gateway-operator`: `0.2.4`
  - `unrelated-mcp-gateway-ui`: `0.2.3`
  - `unrelated-mcp-gateway-managed-fixtures`: `0.2.4`
  - `unrelated-mcp-gateway-stack`: `0.2.4`
- `unrelated-mcp-postgres`: unchanged at `0.2.0`

Release tags: `adapter-v0.13.0`, `gateway-v0.13.0`, and `ui-v0.9.0`.

### Web UI redesign (`0.9.0`)

- Redesigned the tenant UI and its primary workflows around a consistent visual system.
- Improved accessibility across forms and audit event details, including focus-managed drawers.
- Centralized tenant API proxying and strengthened UI request handling and security headers.

### Runtime and security refresh (`0.13.0` line)

- Refreshed patched Rust lockfile dependencies, including `anyhow` `1.0.103` and `quinn-proto`
  `0.11.16`, for the Adapter, Gateway, CLI, and Operator release builds.
- Updated the migrator build to Go `1.26.5` and `dbmate` `2.34.1`.
- Updated the UI runtime image to upgrade Alpine `zlib`, `libcrypto3`, and `libssl3` packages.
- Updated CI security tooling to `cargo-deny` `0.20.2`, Trivy setup action `0.3.1`, and Trivy
  `0.72.0`.

### Helm, examples, and documentation

- Updated quickstart, Helm, crate, package, and UI fallback versions for the new release lines.
- Corrected the Operator chart's default image repository to
  `ghcr.io/unrelated-ai/mcp-gateway-operator`.
- Removed the unused `GATEWAY_ADMIN_TOKEN` Secret/value plumbing from the UI chart; tenant access
  continues to use the tenant token stored in the UI session cookie.
- Reworked the root README for first-time readers and synchronized component, deployment, CLI,
  security, architecture, and UI documentation with the current implementation.

### Upgrade notes

- No Gateway database migration, API contract change, or Adapter configuration migration is
  required for this release.
- Remove obsolete `gatewayui.auth.adminToken` (stack chart) or `auth.adminToken` (standalone UI
  chart) overrides; the UI never consumed this value.
- The UI now sends `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`, so
  embedding it in an iframe is intentionally unsupported.

## 2026-06-02

Release versions:

- Adapter: `0.12.4`
- Gateway: `0.12.4`
- Gateway admin CLI: `0.12.4`
- Gateway Operator: `0.12.4`
- Tenant-level Web UI: `0.8.3`
- Helm charts updated: `unrelated-mcp-gateway`, `unrelated-mcp-gateway-ui`, `unrelated-mcp-gateway-operator`, `unrelated-mcp-gateway-stack`, `unrelated-mcp-gateway-managed-fixtures`

### Security dependency refresh (0.12.4 / 0.8.3)

- Upgraded Rust dependency baselines across the adapter, gateway, CLI, operator, and tool crates, including `rmcp` `1.7.0`, `reqwest` `0.13.4`, `jsonschema` `0.46.5`, `kube` `3.1.0`, and patched lockfile transitive dependencies `astral-tokio-tar` `0.6.2` and `rustls-webpki` `0.103.13`.
- Updated gateway error response handling for the newer `rmcp` optional JSON-RPC error id shape.
- Updated the migrator build to use the patched Go toolchain image.
- Refreshed the UI dependency baseline to Next `16.2.7`, React `19.2.5`, and ESLint `9.39.4`, with package overrides for patched transitive dependencies.

## 2026-04-18

Release versions:

- Adapter: `0.12.3`
- Gateway: `0.12.3`
- Gateway admin CLI: `0.12.3`
- Gateway Operator: `0.12.3`
- Tenant-level Web UI: `0.8.2`
- Helm charts updated: `unrelated-mcp-gateway`, `unrelated-mcp-gateway-ui`, `unrelated-mcp-gateway-operator`, `unrelated-mcp-gateway-stack`, `unrelated-mcp-gateway-managed-fixtures`

### Adapter + Gateway line (0.12.3)

- Upgraded the MCP transport stack to `rmcp` `1.5.0` across adapter/gateway shared crates and aligned request/session handling with the newer builder-style API surface.
- Upgraded `reqwest` to `0.13.2` across the adapter, gateway, CLI, operator, and shared test/tooling crates for a consistent HTTP client baseline.
- Refreshed gateway crypto/schema dependencies used by tenant auth and validation paths, including `jsonwebtoken` `10.3.0`, `hmac` `0.13.0`, `sha2` `0.11.0`, and `jsonschema` `0.46.0`.
- Switched gateway random-byte generation for proxy keys and encrypted-secret nonces to `getrandom`, removing older RNG wiring that no longer matched the refreshed dependency set.

### Adapter runtime + packaging (0.12.3)

- Preserved pre-upgrade streamable HTTP behavior while moving to the newer `rmcp` server/session configuration model by keeping SSE retry hints disabled for existing client compatibility.
- Explicitly disabled adapter host allow-listing while on the new `rmcp` server config path until it becomes a configurable deployment setting.
- Reworked the migrator image build to use a patched Go-built `dbmate` binary on Alpine `3.23` instead of inheriting from the upstream `dbmate` image.
- Updated gateway and operator runtime images to Alpine `3.23`.

### Web UI (0.8.2)

- Fixed the unlock flow button enablement by tracking the current tenant-token draft directly instead of relying on watched form state.
- Fixed onboarding progress restore so saved steps `2` and `3` resume correctly, while invalid/completed values still fall back to step `1`.
- Refined Settings transport-limit baseline handling so autosave compares against a stable derived baseline rather than transient initialization state.
- Refreshed UI framework/tooling dependencies on the `0.8.x` line, including Next `16.2.4`, React `19.2.5`, ESLint `10`, and TypeScript `6`.

## 2026-04-01

Release versions:

- Adapter: `0.12.2`
- Gateway: `0.12.2`
- Gateway admin CLI: `0.12.2`
- Gateway Operator: `0.12.2`
- Tenant-level Web UI: `0.8.1`
- Helm charts updated: `unrelated-mcp-gateway`, `unrelated-mcp-gateway-operator`, `unrelated-mcp-gateway-stack`, `unrelated-mcp-gateway-managed-fixtures`

### Security + release hardening (0.12.2 line)

- Upgraded `testcontainers` to `0.27.2` in adapter/gateway dev dependencies, which pulls patched `astral-tokio-tar` `0.6.0` and clears `RUSTSEC-2026-0066`.
- Upgraded the Gateway migrator image base to `amacneil/dbmate:2.32.0` and kept `zlib` upgrade, clearing previous Trivy HIGH/CRITICAL findings in `dbmate`.
- Added `cargo-deny` advisory checks to local and CI security gates (`make security` + dedicated workflow) for layered Rust advisory coverage.

### Web UI (0.8.1)

- Refreshed UI dependencies to newer compatible versions on the existing `0.8.x` release line.

## 2026-03-10

Release versions:

- Adapter: `0.12.0`
- Gateway: `0.12.0`
- Gateway admin CLI: `0.12.0`
- Gateway Operator: `0.12.0`
- Tenant-level Web UI: `0.8.0`
- Helm charts updated: `unrelated-mcp-gateway`, `unrelated-mcp-gateway-ui`, `unrelated-mcp-gateway-operator`, `unrelated-mcp-gateway-stack`, `unrelated-mcp-gateway-managed-fixtures`, `unrelated-mcp-postgres`

### Gateway + admin API + CLI (0.12.0)

- Fixed profile upstream binding in admin profile writes:
  - when a tenant-owned managed upstream exists, logical upstream IDs now resolve to the tenant-owned internal ID before persistence
  - avoids broken tool routing / empty `tools/list` results for managed profile bindings in Mode 3
- Hardened tenant API key behavior:
  - list/create/revoke API key operations now require the tenant to be enabled
- Hardened OpenAPI resolver outbound behavior:
  - external `$ref` URL fetches now pass outbound safety checks before network access
  - resolver network errors are normalized/sanitized for clearer operator-facing diagnostics
- Refreshed MCP protocol internals on `rmcp` `1.1.0` and updated request handling paths/tests to align with the newer constructor/parameter model.

### Adapter (0.12.0)

- Removed legacy MCP JSON import mode from runtime config:
  - `imports`-based `mcp-json` loading is no longer accepted
  - legacy `--mcp-config` input path support is removed
- `--print-effective-config` now redacts sensitive auth values (bearer/header/query/basic credentials) so output is safe to share in logs/tickets.
- Updated MCP request wiring to the `rmcp` `1.1.0` model with corresponding runtime/test coverage refresh.

### Gateway Operator (0.12.0)

- Operator ships on the `0.12.0` gateway release line for version alignment across gateway-managed runtime components.
- No operator-only behavior changes were introduced in this release.

### Web UI (0.8.0)

- Reworked tenant unlock/session handling:
  - added server-backed unlock endpoint (`/api/session/unlock`) that validates tenant tokens against Gateway before session establishment
  - tenant token cookie is now set as `httpOnly` by the server route
- Added dedicated logout/lock endpoint (`/api/session/logout`) with safe redirect handling for both sidebar and settings lock flows.
- Expanded UI session route tests and added UI test execution to release gate checks.

### Migration notes (0.12.0 line)

- Adapter configs using legacy `imports` (`type: mcp-json`) or `--mcp-config` must be migrated to the unified `servers` model before upgrade.
- Gateway now rejects legacy `v1.<payload>.<signature>` session token format; clients should establish fresh sessions after upgrade.
- OpenAPI external reference URLs are now enforced by outbound safety policy; blocked refs need policy-compliant targets.

## 2026-03-07

Release versions:

- Adapter: `0.11.0`
- Gateway: `0.11.0`
- Gateway admin CLI: `0.11.0`
- Gateway Operator: `0.11.0`
- Tenant-level Web UI: `0.7.0`
- Helm charts updated: `unrelated-mcp-gateway`, `unrelated-mcp-gateway-ui`, `unrelated-mcp-gateway-operator`, `unrelated-mcp-gateway-stack`, `unrelated-mcp-gateway-managed-fixtures`, `unrelated-mcp-postgres`

### Gateway + admin API + CLI (0.11.0)

- Added Managed MCP control-plane APIs and persistence for:
  - deployable catalog entries
  - deployment requests (`pending`/`reconciling`/`ready`/`failed`) with desired-state fields
  - reconciler heartbeat signaling
- Added backend readiness enforcement for managed deployments:
  - `UNRELATED_MANAGED_MCP_BACKEND_MODE` (`none|k8s|docker`)
  - reconciler heartbeat TTL checks and stale-request sweeper
  - fail-fast behavior when managed deployment backend is unavailable
- Added upstream network/lifecycle controls:
  - upstream `networkClass` (`external` / `cluster-internal-managed`)
  - endpoint lifecycle states (`active` / `draining`) and targeted endpoint update APIs
  - upstream session activity tracking APIs to support safe endpoint rollout/drain decisions
- Hardened managed/external boundary behavior:
  - tenant APIs cannot self-assign `cluster-internal-managed`
  - control-plane-authenticated callers can assign managed network class for operator-managed upstreams
- Extended CLI upstream UX to surface and set network class/lifecycle-aware endpoint data.

### Gateway Operator (0.11.0)

- Introduced OSS Gateway Operator runtime for `McpServer` reconciliation:
  - manages Kubernetes `Deployment` + `Service` resources
  - registers and updates Gateway upstream wiring
  - handles endpoint lifecycle transitions and cleanup (`disable-endpoint` or `delete-endpoint`)
- Added rollout behavior for endpoint replacement:
  - mark old endpoint `draining`
  - wait for in-flight session activity to clear (or timeout policy)
  - finalize by disable/delete and support explicit rollback trigger
- Added finalizer-based idempotent cleanup and optional leader election via Kubernetes Leases.
- Added managed deployment intake support for both `k8s` and `docker` backend modes plus reconciler heartbeat publishing.

### Web UI (0.7.0)

- Added Managed MCP tenant flows:
  - deployable catalog listing
  - managed deployment request/create/update flow
  - dedicated “Managed MCP” source onboarding page
- Added managed upstream visibility:
  - deployment metadata/status in sources list and upstream detail pages
  - lifecycle-oriented upstream endpoint presentation and session activity awareness
- Added/expanded tenant-facing API routes for managed deployables/deployments, endpoint lifecycle operations, and session activity queries.

### Helm and deployment packaging

- Expanded Helm packaging for operator, gateway, UI, stack umbrella chart, optional Postgres, and managed fixture seeding.
- Added dev/prod/kind-local value profiles and documented local image workflows for testing unmerged Gateway/UI/Operator changes.
- Synced Operator CRD into Helm packaging and added repo guardrails to prevent CRD drift.

### CI/CD and security (0.11.0 line)

- Gateway-tagged releases (`gateway-vX.Y.Z`) now publish the operator image with the same `X.Y.Z` version line as gateway/migrator.
- Added dedicated operator Trivy workflow and updated reusable Trivy image workflow wiring.
- Hardened Docker/CI release pipeline details and refreshed release documentation for the multi-component tag model.

### Migration notes (0.11.0 line)

- Run Gateway DB migrations before rolling out `0.11.0` components (new managed deployment + heartbeat tables/columns).
- Managed deployment requests now require an enabled backend mode and healthy reconciler heartbeat; misconfigured setups fail fast instead of remaining pending indefinitely.
- For operator-managed in-cluster upstreams, use `networkClass=cluster-internal-managed`; tenant-facing APIs remain restricted to `external`.

## 2026-02-14

Release versions:

- Adapter: `0.10.0`
- Gateway: `0.10.0`
- Gateway admin CLI: `0.10.0`
- Tenant-level Web UI: `0.6.0`

### Gateway (0.10.0)

- Added per-profile MCP trust-policy controls under `mcp.security`:
  - signed proxied request IDs (`signedProxiedRequestIds`)
  - per-upstream client capability passthrough/strip/allowlist and optional client-info rewrite
  - per-upstream server->client request allow/deny filtering
- Added transport/payload hardening:
  - byte limits for downstream `POST /{profile_id}/mcp` and SSE `data:` payloads
  - optional JSON complexity caps (depth, array length, object keys, string bytes)
  - tenant-level defaults via `GET|PUT /tenant/v1/transport/limits` with per-profile overrides via `mcp.security.transportLimits`
  - payload-limit audit event `mcp.payload_limit_exceeded` in Mode 3
- Improved HA behavior in Mode 3:
  - Postgres `LISTEN/NOTIFY` invalidation fanout for per-node cache clearing on writes
  - local invalidation dispatcher for tool-routing cache updates
  - additional integration coverage for cross-node notification/replay paths
- Hardened upstream connectivity and auth:
  - upstream MCP endpoint URLs require `https://` by default
  - dev-only override for cleartext upstreams via `UNRELATED_GATEWAY_UPSTREAM_ALLOW_HTTP=1`
  - explicit outbound auth config for upstream MCP endpoints (`bearer`, `basic`, `header`, `query`) while still never forwarding downstream caller auth
- Refactored profile/upstream proxy internals and request-parameter handling; refreshed MCP/tooling dependencies.

### Adapter (0.10.0)

- Added optional static bearer-token protection for Adapter HTTP endpoints (including `/mcp`).
- Refactored adapter bearer-token auth handling across config/runtime HTTP paths.
- Integrated shared `unrelated-env` parsing helpers and refreshed dependency/runtime hardening.

### Web UI (0.6.0)

- Added Profile **Security** tab for MCP trust-policy controls.
- Added tenant transport-limits management in **Settings** plus per-profile transport-limits overrides.
- Expanded profile/upstream editing UX and normalized MCP settings handling for the new security model.
- Added a reusable callout UI primitive and improved profile connection/security flows.

### CI/CD and docs

- Replaced the legacy combined security workflow with dedicated RustSec + Trivy image workflows (adapter, gateway, migrator, UI).
- Expanded docs for bearer-token auth, MCP proxying/security settings, transport limits, and outbound safety behavior.
- Clarified release/versioning expectations for component-scoped tags and version guards.

### Migration notes

- Upstream MCP endpoint URLs now default to **`https://` required**.
- Existing `http://` upstream MCP endpoints may fail validation/connect after upgrade.
- Recommended migration path:
  - move upstream endpoints to `https://`, then deploy
  - for local/dev-only rollouts, set `UNRELATED_GATEWAY_UPSTREAM_ALLOW_HTTP=1` temporarily
  - remove that override once upstreams are migrated to HTTPS
- This HTTPS scheme policy is separate from private-network SSRF controls (`UNRELATED_GATEWAY_OUTBOUND_ALLOW_PRIVATE_NETWORKS`).

## 2026-02-02

- Gateway: `0.9.0`
- Gateway admin CLI: `0.9.0`
- Tenant-level Web UI: `0.5.0`

### Gateway (0.9.0)

- Add audit logging for tenant and profile management operations (create, update, delete).
- Add per-tenant audit settings (enable/disable, retention period).
- Add audit event query endpoint with filtering and pagination.
- Add audit analytics endpoints (tool calls by tool, tool calls by API key).
- Add audit retention cleanup endpoint and automatic purge of expired events.
- Add integration tests for audit events, audit retention, and tenant API audit trails.
- Dockerfile/Makefile: security enhancements and improved test coverage targets.

### Web UI (0.5.0)

- Add Audit page with event list, filtering, and detailed event view (summary, payload, metadata).
- Add audit settings management (enable/disable logging, set retention period) on the Settings page.

## 2026-01-26

- Gateway: `0.8.1`
- Gateway admin CLI: `0.8.1`
- Tenant-level Web UI: `0.4.2`

### Gateway (0.8.1)

- Fix profile deletion to be a hard delete in Postgres mode (including cleanup of durable contract events).
- Tenant API: `DELETE /profiles/:id` now returns a JSON `{ ok: true }` response on success.

### Web UI (0.4.2)

- Unlock page: replace the “Settings” link with an inline “I want to know how” reset guide modal (includes `make up-reset`).
- Fix modals being clipped/hidden by layout effects by rendering modals via a portal.
- Improve confirm/warning modal spacing and general toggle consistency across pages.
- Profile tools: fix the “Enabled only / All tools” switch layout and prevent tool allowlist resets when disabling the last tool.
- Reduce UI flicker by avoiding unnecessary automatic surface re-probes after small edits.

## 2026-01-24

- Tenant-level Web UI: `0.4.1`

### Web UI (0.4.1)

- Fix Profile auth editor to use a draft + explicit Apply (discard on Cancel/outside-click).
- Fix Profile metadata editor stacking/duplication by making it a modal (Cancel now closes + discards).
- OpenAPI source editor: standardize the Discovery enable/disable control to match the app’s toggle style.
- UI Docker image: remove bundled `npm`/`npx` from runtime to reduce vulnerability surface (Trivy tar CVEs).

## Initial public release

- Adapter: `0.9.0`
- Gateway: `0.8.0`
- Gateway admin CLI: `0.8.0`
- Tenant-level Web UI: `0.4.0`

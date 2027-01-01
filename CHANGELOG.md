# Changelog

All notable changes to HramServers Control Grid are documented here. Versions are development previews until the install/update acceptance gates pass.

## [1.1.0-beta.1] — 2027-01-01

### Added
- Customer groups, batch actions, lifetime traffic quotas, and per-node access groups.
- VLESS/TCP/TLS and REALITY profiles, traffic counter deduplication and credential revocation.
- Client portal QR codes, referral codes, manual/test invoices, viewer role, SQLite backup and restore, and test-only Telegram/Stripe adapters.

### Verified
- Windows Edge desktop/mobile E2E and migration of a disposable 1.0 database; five API integration tests.
- Independent Ubuntu VPS lab: five integration tests, isolated Xray TLS/REALITY, real traffic counters, quota, revoke, reactivation and key rotation; loopback admin login and state API.

### Known limitations
- Automatic signed updates and production installer are in development. No live payment or Telegram server used. REALITY recovery required client restart in one scenario. Public network, scale, and mobile VPN clients not yet validated.

## [1.0.0-beta.1] — 2027-01-01

- Independent Python/SQLite backend, original desktop/mobile interface, clients, plans, nodes, subscription URLs, manual payments, audit and personal portal.
- Dedicated Xray node agent with TLS, credential revocation and idempotent usage snapshots; verified via isolated local tunnel.

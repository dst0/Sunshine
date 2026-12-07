# API

Sunshine has a RESTful API which can be used to interact with the service.

Unless otherwise specified, authentication is required for all API calls. You can authenticate using
basic authentication with the admin username and password. On successful login over HTTPS, responses
also issue and renew an `sds_session` session cookie (`Set-Cookie: sds_session=<64-hex>; Path=/;
Secure; HttpOnly; SameSite=Strict; Max-Age=3600`, bound to the request `Authorization` header MAC
and credentials fingerprint, with a 1-hour idle TTL), allowing an already-logged-in session with the
same credentials to continue even if that source address is later rate-limited (`429 Too Many Requests`
with a `Retry-After` header).

## CSRF Protection

Every state-changing API request (`POST`, `DELETE`) is protected against Cross-Site Request Forgery (CSRF) attacks:

- **Mandatory `X-CSRF-Token` header:** Both Web UI browser requests and non-browser clients (`curl`, scripts, `sds-installer`) **must** fetch a 64-character hexadecimal token from authenticated `GET /api/csrf-token` (valid for 1 hour) and send it in a single `X-CSRF-Token` request header. Query-string tokens (`?csrf_token=...`) are **not** accepted, and `Origin`/`Referer` headers never bypass the token check.
- **Additional `Origin`/`Referer` validation:** Whenever an `Origin` header (or `Referer` when `Origin` is absent) is sent, it must also match an allowed origin (`https://localhost`, `https://127.0.0.1`, `https://[::1]` on any port, plus `csrf_allowed_origins`). Duplicate `Origin`, `Referer`, or `X-CSRF-Token` headers are rejected with `400`.

**Example:**
```bash
# Get CSRF token
curl -u user:pass https://localhost:47990/api/csrf-token

# Use token in request
curl -u user:pass -H "X-CSRF-Token: your_token_here" \
  -X POST https://localhost:47990/api/restart
```

@htmlonly
<script src="api.js"></script>
@endhtmlonly

## GET /api/csrf-token
@copydoc confighttp::getCSRFToken()

## GET /api/apps
@copydoc confighttp::getApps()

## POST /api/apps
@copydoc confighttp::saveApp()

## POST /api/apps/close
@copydoc confighttp::closeApp()

## DELETE /api/apps/{index}
@copydoc confighttp::deleteApp()

## GET /api/browse
@copydoc confighttp::browseDirectory()

## GET /api/clients/list
@copydoc confighttp::getClients()

## POST /api/clients/unpair
@copydoc confighttp::unpair()

## POST /api/clients/unpair-all
@copydoc confighttp::unpairAll()

## POST /api/clients/update
@copydoc confighttp::updateClient()

## POST /api/clients/permissions
@copydoc confighttp::updateClientPermissions()

## GET /api/config
@copydoc confighttp::getConfig()

## GET /api/configLocale
@copydoc confighttp::getLocale()

## POST /api/config
@copydoc confighttp::saveConfig()

## GET /api/covers/{index}
@copydoc confighttp::getCover()

## POST /api/covers/upload
@copydoc confighttp::uploadCover()

## GET /api/logs
@copydoc confighttp::getLogs()

## POST /api/password
@copydoc confighttp::savePassword()

## GET /api/permissions
@copydoc confighttp::getPermissions()

## POST /api/permissions/request
@copydoc confighttp::requestPermission()

## GET /api/pin
@copydoc confighttp::getPendingPairings()

## POST /api/pin
@copydoc confighttp::savePin()

## DELETE /api/pin
@copydoc confighttp::cancelPairing()

## POST /api/reset-display-device-persistence
@copydoc confighttp::resetDisplayDevicePersistence()

## POST /api/reset-portal-token
@copydoc confighttp::resetPortalToken()

## POST /api/restart
@copydoc confighttp::restart()

## GET /api/virtual-input/license
@copydoc confighttp::getVirtualInputLicense()

## POST /api/virtual-input/license
@copydoc confighttp::updateVirtualInputLicense()

## GET /api/virtual-input/status
@copydoc confighttp::getVirtualInputStatus()

# Grafana v12.1.0 - Unauthenticated Endpoint Analysis

## Complete List of Endpoints Requiring NO Authentication

Source: `pkg/api/api.go` (v12.1.0 tag) - Direct source code analysis

| # | Method | Path | Risk | Purpose |
|---|--------|------|------|---------|
| 1 | GET | `/metrics` | **CRITICAL** | Prometheus metrics (VERIFIED - full infra disclosure) |
| 2 | GET | `/api/health` | LOW | Version + DB status (VERIFIED) |
| 3 | GET | `/login` | INFO | Login page |
| 4 | POST | `/login` | MEDIUM | Login submission (no brute force protection) |
| 5 | GET | `/login/:name` | LOW | OAuth login redirect |
| 6 | GET | `/logout` | INFO | Logout |
| 7 | GET | `/invite/:code` | INFO | Invite acceptance page |
| 8 | GET | `/signup` | INFO | Signup page |
| 9 | GET | `/verify` | INFO | Email verification page |
| 10 | GET | `/user/password/reset` | INFO | Password reset page |
| 11 | GET | `/.well-known/change-password` | INFO | Password change redirect |
| 12 | GET | `/public/plugins/:pluginId/*` | LOW | Plugin static assets |
| 13 | GET | `/avatar/:hash` | **MEDIUM** | Gravatar proxy (SSRF + enum) |
| 14 | GET | `/dashboard/snapshot/*` | HIGH | Snapshot viewing (reqNoAuth) |
| 15 | GET | `/dashboard-solo/snapshot/*` | HIGH | Solo snapshot viewing |
| 16 | POST | `/api/user/signup/options` | MEDIUM | Signup config disclosure (VERIFIED) |
| 17 | POST | `/api/user/signup` | MEDIUM | User registration |
| 18 | POST | `/api/user/signup/step2` | MEDIUM | Registration step 2 |
| 19 | GET | `/api/user/invite/:code` | **HIGH** | Invite info leakage (email, name, org) |
| 20 | POST | `/api/user/invite/complete` | **HIGH** | Complete invite without auth |
| 21 | POST | `/api/user/password/send-reset-email` | MEDIUM | Password reset (user enum) |
| 22 | POST | `/api/user/password/reset` | MEDIUM | Execute password reset |
| 23 | POST | `/api/user/auth-tokens/rotate` | **HIGH** | Token rotation (no explicit auth middleware!) |
| 24 | GET | `/user/auth-tokens/rotate` | **HIGH** | Token rotation redirect |
| 25 | GET | `/api/snapshots/:key` | **HIGH** | View snapshot data (key-only auth) |
| 26 | GET | `/api/snapshots-delete/:deleteKey` | **HIGH** | Delete snapshot (conditional) |
| 27 | POST | `/api/snapshots/` | **HIGH** | Create snapshot (conditional on public mode) |
| 28 | GET | `/api/login/ping` | LOW | Login ping |
| 29 | POST | `/api/login/passwordless/start` | MEDIUM | Passwordless login start |
| 30 | POST | `/api/login/passwordless/authenticate` | MEDIUM | Passwordless auth |
| 31 | GET | `/femt` | LOW | Frontend metrics (reqNoAuth, feature flag) |
| 32 | GET | `/bootdata` | MEDIUM | Boot data (reqNoAuth, feature flag) |
| 33 | GET | `/public-dashboards/:accessToken` | **HIGH** | Public dashboard data |

---

## NEW CRITICAL FINDING: Auth Token Rotation Without Auth Middleware

**Endpoint:** `POST /api/user/auth-tokens/rotate`
**Auth Required:** NO explicit middleware listed in route registration

This endpoint rotates authentication tokens. While it likely relies on existing session cookies internally,
the absence of explicit authentication middleware (`reqSignedIn`) in the route registration is a significant
security concern. If CSRF protections are weak, an attacker could force token rotation on a victim's session.

### Attack Scenario:
1. Victim is logged into Grafana
2. Attacker sends CSRF request to `POST /api/user/auth-tokens/rotate`
3. Victim's auth token is rotated, potentially causing session issues
4. Combined with other attacks, could lead to session hijacking

---

## Avatar Endpoint - SSRF + Email Enumeration

**Endpoint:** `GET /avatar/:hash`
**Auth Required:** NO

The avatar endpoint proxies requests to Gravatar using an MD5 hash of the user's email:

```
GET /avatar/<md5(email)>
```

### Risks:
1. **SSRF**: Makes server-side HTTP request to `gravatar.com` - if Gravatar URL is configurable or
   the hash parameter is not properly validated, could be directed to internal services
2. **User Enumeration**: By computing MD5 hashes of known email addresses and checking if avatars
   are returned, attackers can confirm which emails have Grafana accounts
3. **No Rate Limiting**: Can be used for mass email enumeration

### PoC - Email Enumeration:
```python
import hashlib
import requests

emails = ["admin@company.com", "user@company.com", "test@company.com"]
for email in emails:
    md5_hash = hashlib.md5(email.lower().encode()).hexdigest()
    r = requests.get(f"https://grafana.example.com/avatar/{md5_hash}")
    # Different response sizes indicate Gravatar exists (real email)
    print(f"{email}: {len(r.content)} bytes")
```

---

## Snapshot Endpoints - Detailed Analysis

### Create Snapshot (POST /api/snapshots/)

When `SnapshotPublicMode` is enabled (check via frontend settings), this endpoint allows
**unauthenticated snapshot creation**:

```bash
curl -X POST https://grafana.example.com/api/snapshots/ \
  -H "Content-Type: application/json" \
  -d '{
    "dashboard": {
      "title": "Exfiltrated Data",
      "panels": [{"title": "Sensitive Data", "type": "text", "options": {"content": "..."}}]
    },
    "name": "data-exfil",
    "expires": 86400
  }'
```

Response includes `key` (for viewing) and `deleteKey` (for deletion). Both act as bearer tokens.

### View Snapshot (GET /api/snapshots/:key)

Returns FULL dashboard data including:
- All panel configurations
- Query results embedded in snapshot
- Datasource information
- Variable values (may contain sensitive data)

### Delete Snapshot (GET /api/snapshots-delete/:deleteKey)

Anyone with the `deleteKey` can delete the snapshot. The `deleteKey` is returned at creation time
and is the ONLY authorization mechanism.

---

## Passwordless Login - No Rate Limiting

**Endpoints:**
- `POST /api/login/passwordless/start` - Initiates passwordless login
- `POST /api/login/passwordless/authenticate` - Completes passwordless auth

These endpoints have quota middleware but no rate limiting on attempts.
An attacker could:
1. Brute force magic link tokens
2. Flood user inboxes with login links (email bombing)
3. Enumerate valid email addresses through response differences

# Operations runbook (procedures assessors ask for)

## Contents
1. Break-glass / admin recovery
2. Unlocking a locked account (V-222433)
3. Temporary and emergency accounts (V-222409, V-222410)
4. CRL refresh (V-222553)
5. Audit off-load and alerts (V-222481..V-222485, V-222417..V-222422)
6. Re-running apply / verify (drift control)
7. Upgrading Keycloak
8. Delegated account creation: allowed e-mail domains (stig-accounts)
9. Account administration from another application's page (admin-API client profile, step-up)
10. First sign-in through an identity provider binds a pending invite (optional)

## 1. Break-glass / admin recovery
After hardening, the admin realm has no password grant (ROPC denied), the bootstrap admin is deleted, and
admins log in only with the Alt Token. If every admin is locked out:
```
# on the Keycloak host, same image/config/DB as the running server
export RECOVERY_SECRET=$(openssl rand -hex 24)
docker compose run --rm --no-deps -e RECOVERY_SECRET keycloak \
  bootstrap-admin service --client-id=break-glass-recovery --client-secret:env=RECOVERY_SECRET --optimized
```
Kubernetes: run the same command as a one-off pod with the Keycloak Deployment's image, env and secret volumes
(e.g. `kubectl debug deploy/keycloak --copy-to=kc-recovery --container=keycloak -- /opt/keycloak/bin/kc.sh
bootstrap-admin service --client-id=break-glass-recovery --client-secret:env=RECOVERY_SECRET --optimized`, with
RECOVERY_SECRET added to the copy's env), then delete the copy. (Tested with Compose against the same database.)

This creates a temporary admin *service client* (flagged `is_temporary_admin`). Use it via
`KC_CLIENT_ID=break-glass-recovery KC_CLIENT_SECRET=$RECOVERY_SECRET kcstig.py ...` to repair, then run
`kcstig.py apply --profile p.json --admin-only --harden-master --remove-bootstrap-admin` with the normal
automation credentials - it deletes temporary admin users AND clients, and `verify` fails
`master.no_bootstrap_admin` until it is gone. Log the event and notify the ISSO (tested in the lab).

## 2. Unlocking a locked account (V-222433)
`permanentLockout=true`: after 3 failures in 15 minutes the account stays disabled until an admin acts.
Approved procedure (have the ISSM/ISSO sign it):
1. The user contacts the service desk; identity is verified in person or by a callback to the number of record
   plus a second identity attribute (never by e-mail alone).
2. Admin console > realm > Users > the user > toggle *Enabled* (or Sessions/Brute force "Unlock").
3. If a password compromise is suspected: Credentials > Reset password (temporary) - the user must change it
   at next login (V-222547).
4. Record ticket number, verifier, time. The admin event (`STIG-ACCOUNT-EVENT action=ENABLED_OR_MODIFIED`)
   is the system record.

## 3. Temporary and emergency accounts
- Temporary: create with attribute `account_type=temporary`; workflow `stig-temp-account-72h` disables it
  72 h after creation. The runner interval (`step-runner-task-interval=900` s) bounds the lateness to 15 min.
- Emergency: `account_type=emergency` exempts the account from the 35-day inactivity workflow. Restrict who
  may delete such accounts (fine-grained admin permissions) and review them quarterly.
- Inactivity: workflow `stig-disable-inactive-35d` (`on: user-created or user-authenticated`,
  `restart-in-progress: true`) disables users 35 days after creation or their last logon.

## 4. CRL refresh
`scripts/fetch_dod_pki.sh /srv/keycloak-stig --crl-only` daily, e.g. systemd timer or
`17 3 * * * root /opt/kcstig/scripts/fetch_dod_pki.sh /srv/keycloak-stig --crl-only >> /var/log/kc-crl.log 2>&1`.
Alert if a CRL's nextUpdate is within 24 h (Keycloak refuses stale CRLs: logins would fail closed).

## 5. Audit off-load and alerts
- Events reach the SIEM through `log=console,syslog` (`log-syslog-endpoint`), JSON console, and the HTTP access
  log. User events (LOGIN, LOGIN_ERROR, LOGOUT, CODE_TO_TOKEN, REFRESH_TOKEN, UPDATE_PASSWORD ...) and admin
  events (with representation) are logged by `jboss-logging` at INFO/WARN.
- SIEM alert rules to create:
  - `STIG-ACCOUNT-EVENT` -> notify SA + ISSO (account create/modify/disable/enable/remove).
  - `STIG-CONCURRENT-LOGON` -> notify (concurrent logons from different workstations, V-222672).
  - `error="user_temporarily_disabled"` / lockouts -> notify.
  - syslog silence > 5 min from a Keycloak node -> audit-failure alert (V-222484/V-222485).
- Retention: 30 months (12 online + 18 cold), 5 years for SAMI (V-222621) in the SIEM. `eventsExpiration` in
  Keycloak is only the local buffer (default 90 days).

## 6. Drift control
Run `kcstig.py verify --profile p.json --live-url https://... --deploy-dir <stack> --strict` from CI nightly
with the automation service account. Non-zero exit = drift. Attach the generated `.ckl/.cklb` to eMASS.
`apply` is idempotent: flows are rebuilt, workflows are only replaced when their definition changed (so the
inactivity clocks of existing users are preserved).

## 7. Upgrading Keycloak (tested 26.7.5 -> 26.8.2 in place on the same database)
1. `scripts/build_images.sh --base-image <new image> --tag <new>-stig ...` (recompiles the SPI for that version).
2. Roll the Keycloak image; Keycloak migrates the database on start ("Migrating older model to 26.8.0").
3. Run the apply job. Workflows are left untouched when unchanged, so users' 35-day/72-hour timers survive
   (same workflow IDs before and after, verified).
4. **Crossing into 26.8 from an older release:** the admin API starts requiring the `kc-admin-api` audience and the
   existing automation service account does not get that scope during migration - the apply job fails with 401
   (`kcstig.py` prints this diagnosis). Recover once:
   ```
   export RECOVERY_SECRET=$(openssl rand -hex 24)
   <run the new Keycloak image with the same env/secrets>: kc.sh bootstrap-admin service --client-id=break-glass-recovery --client-secret:env=RECOVERY_SECRET --optimized
   KC_CLIENT_ID=break-glass-recovery KC_CLIENT_SECRET=$RECOVERY_SECRET kcstig.py apply --profile p.json --harden-master --automation-secret-file <file>   # adds kc-admin-api
   KC_CLIENT_ID=stig-automation ... kcstig.py apply --profile p.json --harden-master --remove-bootstrap-admin ...           # deletes the recovery client
   ```
5. Run `verify` and `e2e_check.py` (tested: 20/20 and clean verify after the upgrade).
6. Re-check `references/keycloak-notes.md` against the release notes (build-time options, admin API, client-policy
   executors, theme page IDs, workflow syntax).
7. Diff `assets/theme/dod-stig/login/login.ftl` against the new release's keycloak.v2 `login/login.ftl`: the override
   carries two marked changes (the Request access link) and must be re-based on the new upstream file.

### A "Request access" link on the sign-in pages (optional)

The card sign-in page and the password page can show "No account yet? Request access" with a short note, for people
who reach the IdP without an account. It is off until the realm names the address:

| Realm attribute | Meaning |
|---|---|
| `stig.login.request-access-url` | the link's address: a plain absolute `https://` URL with a host (no user-info, quotes, angle brackets, whitespace or non-ASCII; at most 2048 characters). The scheme must be written in lowercase, `https://`: `HTTPS://` is refused like anything else. Anything else: no link. |
| `stig.login.request-access-note` | optional, the sentence under the link (plain text, at most 300 characters, no markup); unset: the theme's default |

Set them read-modify-write: GET the realm's attributes, add the key, PUT the whole map back. A realm update REPLACES the attributes map, so a PUT carrying one key deletes every other realm attribute. The link sits
below the sign-in options, after the DoD Notice and Consent banner (which must be acknowledged first), and on no later
page (OTP, required actions). The password page's link comes from a `dod-stig` override of keycloak.v2's `login.ftl`
(two marked changes): **re-check it against keycloak.v2's `login.ftl` at every Keycloak upgrade (§7).**

## 8. Delegated account creation: allowed e-mail domains (stig-accounts)

### Changing the allowed domains from an application page (`stig-accounts/settings/email-domains`)

An IdP user manager can read and change the realm's `stig.accounts.email-domains` from an application's admin page:
- `GET stig-accounts/settings/email-domains` answers `{"domains": [...], "version": "<sha256>", "default": true|false,
  "overridden_by": ["<clientId>", ...]}`. `default` means the attribute is unset (`.mil` applies). `overridden_by` names
  clients whose own attribute wins over the realm's for their callers.
- `PUT stig-accounts/settings/email-domains` with `{"domains": [...], "version": "<the version read>"}`:
  - 200 with the new value;
  - 409 when the stored value changed since that read (nothing is written);
  - 400 naming the first bad entry;
  - 403 when the caller may not, 429 over the limit, 401 with the step-up challenge when the sign-in is stale.
- **The rules for a list:** 1 to 100 entries, trimmed and lower-cased, with duplicates dropped. Every entry is a domain
  (a leading dot means the domain and everything under it). No whole top-level domain except `.mil` and `.gov`. One bad
  entry refuses the whole list, so nothing that would make every create fail is ever stored.
- **Who:** a direct member of `/roles/idp-email-domains-manager` who is also a direct member of `/roles/idp-user-manager`
  or `/roles/idp-admin` (holding `query-users` is not enough: auditors and application managers hold it too), through
  an onboarding client
  whose operations list names `email-domains` (stig-extensions capability `admin-api-profile=4`). Never an account
  operator. The group carries no realm-management role.
  - Grant it with `idp-admin.py grant <user> idp-email-domains-manager`. That is refused unless the account is, or is
    granted in the same command, `idp-user-manager` or `idp-admin`; `invite` and a pending promotion refuse it the same
    way. A refusal shows at most 64 characters of the entry, with control characters escaped and digit runs masked.
  - **Order:** deploy the image first, then add `email-domains` to the client's operations. An older extension
    refuses every request from a client listing an operation it does not know, and `onboarding-client-setup` refuses
    to list it on an image below capability 4.
- **Limits and records:** 20 writes an hour and 60 reads a minute per caller, never raised by classroom mode. Each
  change is an admin event (`UPDATE` on the realm, with `added`, `removed` and `count`) and a `STIG-ACCOUNTS settings
  email-domains` line.
- **What it governs:** only account creation and an e-mail change through update-profile. Existing accounts keep
  their addresses.

### Rate limits, and classroom mode

Per caller, per sliding hour: **100 creates**, **100 of each portal operation** (reset-otp, reset-password, unlock,
logout, the card operations, enable, ...), **20 disables**; status 60 calls a minute. Sized for a class of 100 an hour.
The create limit also bounds how fast a caller can learn whether a username or address exists.

**Classroom mode** raises one application's create and portal-operation limits **x4** for 1-240 minutes, then they fall
back by themselves:
- `POST stig-accounts/classroom?app=<app>` with `{"minutes": 1..240}` switches it on; `{"off": true}` switches it off.
  `GET stig-accounts/classroom?app=<app>` answers `{"active": true|false, "until": <epoch ms>}`.
- Only the application's administrators: its account operator (role re-checked per call) or an IdP user manager whose
  delegation covers the application's root group. A listed operation (`classroom`); the switch is a write (step-up).
- **Renewing:** posting `{"minutes": n}` again while it runs replaces the end time with now + n minutes, still at most
  240 minutes from now. It never adds to the time left.
- Stored as `stig.accounts.classroom-until` on `/operators/<app>-account-ops` (never on the realm). A value more than
  4 hours ahead (a hand edit) is ignored. Each change is an admin event and a `STIG-ACCOUNTS classroom` line.

> **Upgrade note.** The built-in default no longer includes any domain other than `.mil`, and a configured value
> is now authoritative and fails closed. **Before upgrading**, set `stig.accounts.email-domains` (on the realm, or
> on the calling client) to the list you rely on, or creations for those domains are refused with 403.
>
> | Situation | Before | After |
> |---|---|---|
> | Attribute unset on both client and realm | `.mil` plus one built-in non-`.mil` domain | `.mil` only |
> | Client attribute set but blank | fell through to the realm attribute | no domain allowed for that caller |
> | Realm attribute set but blank | fell back to the built-in default | no domain allowed |
> | A list with one malformed entry (`*.mil`, `@x.org`, `x .org`, a trailing dot as in `example.org.`, an underscore as in `my_org.mil`) | the bad entry was skipped and the rest applied | no domain allowed: one bad entry disables the whole list |
> | A well-formed list | applied | applied (unchanged) |
The `stig-accounts` admin endpoint (in `stig-extensions.jar`) lets an IdP user manager, or an application's service
account holding `realm-management/query-users`, create accounts. It creates them only for e-mail addresses in an
allowlist of domains:

| Where | Attribute | Scope |
|---|---|---|
| The caller's client (service-account callers) | `stig.accounts.email-domains` | that caller only; wins over the realm |
| The realm | `stig.accounts.email-domains` | every caller without a client value |

- Value: a comma list. `.mil` matches any domain ending in `.mil`; `example.org` matches exactly that domain, not
  its subdomains. Example: `.mil,example.org`.
- **Unset on both: `.mil` only.** Every other organization's domain must be configured explicitly.
- **Set but with no entries, or with any malformed entry** (`*.mil`, `@example.org`, `x .org`): **no domain is
  allowed**. The endpoint fails closed and refuses every creation with "e-mail domain not allowed for this caller".
  To switch delegated creation off for a caller, set `,`. Keycloak may drop an attribute set to an empty string,
  which would bring back the `.mil` default.
- A configured value replaces the default. Keep `.mil` in it if you still want it.
- `kcstig.py apply` does not touch realm attributes, so the value survives re-runs.

Set it on the realm (every caller):
```bash
kcadm.sh update realms/<realm> -s 'attributes."stig.accounts.email-domains"=".mil,example.org"'
```
or on one calling client:
```bash
kcadm.sh update clients/<client uuid> -r <realm> -s 'attributes."stig.accounts.email-domains"="example.org"'
```
Check it with `kcadm.sh get realms/<realm> --fields attributes`. Refusals are logged as `STIG-ACCOUNTS-REFUSED`
and name the domain list in force.

Other `stig-accounts` limits, whoever calls: at most **100 creations and 20 disables per caller in any 60 minutes** (creations x4 while the application's classroom mode runs; see "Rate limits, and classroom mode")
(a sliding window: each one holds a slot for exactly an hour; 429 beyond; a refused disable leaves the account enabled;
a creation claims its slot after the caller's own mistakes - malformed input, a domain, a lifespan or a group it
cannot manage, which spend none - and BEFORE the username/e-mail existence check, so every 409 spends one and probing
whether an account exists is capped at 20 an hour; the 409 never says which of the two is taken), a set-up e-mail re-sent at most once per 15 minutes and only
while the account is not set up. Every call may carry an optional `reference` (a body field of `POST /users`,
`?reference=` on the others; 1-64 characters of `A-Z a-z 0-9 . _ : -`, otherwise 400), for example the id of the
request a call fulfils. It is recorded in the admin event's representation and in the `STIG-ACCOUNTS` log line, so an
application's own records can be matched to the IdP's exactly.

## 9. Account administration from another application's page (admin-API client profile, step-up)

Use this when an application wants a page on which **your delegated user managers** create, re-send, disable and move
accounts, without the application holding any credential that can do so. The person signed in to the page acts with
**their own token**; the IdP decides every call by that person's own permissions.

**The client.** A dedicated public OIDC client for that page:

| Setting | Value |
|---|---|
| Client type | public, standard flow with PKCE S256 only (no implicit, direct grant, device, CIBA or token exchange), no service account |
| Redirect URI / web origin | exactly the page's callback, and its origin (the only origin the admin API then answers CORS for) |
| `fullScopeAllowed` | `false` |
| Scope mappings | `realm-management` **`query-users` and `query-groups` only**. Keycloak honours a realm-management role on the admin API only if the client may carry it, so no token from this client ever carries more, whoever signs in (a realm administrator included) |
| Default client scopes | the admin console's: `kc-admin-api` (the admin-API audience), `web-origins` (allowed origins), `basic` (`auth_time`), `acr`, `roles`, `profile`, `email`; no optional scopes, no protocol mappers |
| Tokens | refresh tokens off, short access tokens (300 s), client session idle 10 minutes (V-222390 for an administrative page) |
| `stig.admin-api.profile` | `account-onboarding` |
| `stig.admin-api.max-auth-age` | seconds (30..900, default 300) |
| `stig.admin-api.operations` | optional: the operations it may use, a comma list of `create`, `setup-email`, `disable`, `membership` (group PUT/DELETE) and the portal operations `reset-otp`, `reset-password`, `unlock`, `logout`, `link-cac`, `unlink-cac`, `replace-cac`, `status`. Unset: the first four only (a portal operation is never allowed unless listed). Set but blank, or naming anything else: every request refused. Capability `admin-api-profile=2` (`=3` for a portal operation) |
| Optional | `dpop.bound.access.tokens=true`: tokens bound to a key the page holds (RFC 9449). Keycloak's admin API then refuses the token without a proof from that key, so a token copied out of the page is useless elsewhere |

**What `AdminApiGuardFilter` enforces for such a client** (every caller, administrators included):

- Reads: `users` (search and count), `users/{id}`, `users/{id}/groups`, `groups`, `groups/{id}`, `groups/{id}/children`,
  `groups/{id}/members`, `group-by-path/...`.
- Writes: `POST stig-accounts/users`, `POST stig-accounts/users/{id}/setup-email`, `POST stig-accounts/users/{id}/disable`,
  `PUT` and `DELETE users/{id}/groups/{groupId}`; and, only when the operations list names them, the portal writes
  `POST stig-accounts/users/{id}/reset-otp`, `.../reset-password`, `.../unlock`, `.../logout`, `.../link-cac`.
- The portal read `status` (only when listed): `GET stig-accounts/users/{id}/status` and
  `GET stig-accounts/users/status?id=...` (up to 50). Not stepped up, like the other reads.
- **Anything else: 403**, logged `STIG-ADMIN-API-PROFILE-REFUSED`. Edits, credentials, resets, execute-actions mail,
  impersonation, role mappings, events and clients are therefore unreachable through the page, whoever is signed in.
- **A write whose authentication is older than `stig.admin-api.max-auth-age`** (the token's `auth_time`; a token
  without one counts as too old): **401** with an RFC 9470 challenge,
  `WWW-Authenticate: Bearer error="insufficient_user_authentication", ..., max_age="300"`, logged
  `STIG-ADMIN-API-STEP-UP-REQUIRED`. The page signs the person in again with `max_age` (the realm's full flow: card, or
  password plus OTP) and retries. Reads are not stepped up.
- Another value of `stig.admin-api.profile`, or a malformed max age - **a set but blank value included** (as for
  `stig.accounts.email-domains`): every request from that client is refused (fail closed). No attribute: the client is
  not restricted by this rule.
- A **master-realm** client carrying `stig.admin-api.profile` is refused outright: the master realm is never confined,
  so a client there must not look as if it were.
- **The profile confines the admin API only** (`/admin/realms/...`). The same token still works wherever any token of
  the realm does (userinfo, the account console's API for that person's own account); nothing there reaches other
  accounts, but do not read the profile as a general token restriction.
- Within the profile, Keycloak's own permissions and `stig-accounts`' rules still decide: a delegated user manager
  reaches only the groups their fine-grained permissions cover.

The filter states its capability as `admin-api-profile=<version>` in the allowlist gate's `operationalInfo` (server
info, `providers.authenticator.providers.stig-admin-allowlist-gate`). The version is a number, compared numerically:
**`>= 1` before creating a client with `stig.admin-api.profile`**, **`>= 2` before setting
`stig.admin-api.operations`**, and **`>= 3` before listing a portal operation in it**. An older extension ignores the attribute it does not know, which silently widens the
client: at version 1 an operations list is not enforced, so the client may make all four writes. An operations list
on a client WITHOUT `stig.admin-api.profile` (version 2 and later) refuses every request from that client (403,
`STIG-ADMIN-API-PROFILE-REFUSED`), rather than confining nothing. Its audit lines (`STIG-ADMIN-API-PROFILE-REFUSED`,
`STIG-ADMIN-API-STEP-UP-REQUIRED`, and the filter's `STIG-ADMIN-NOT-ALLOWLISTED` and `STIG-ATTRIBUTE-PROBE-REFUSED`) log
the raw request path with control characters replaced, so a `%0a` in a request cannot forge a line. **Read it before
creating such a client**: on an older
extension the attribute is ignored and the client would reach the whole admin API with no step-up. Also check the
client's shape regularly (scope mappings above all): an added `realm-admin` mapping would put administrator-grade
tokens on an application's origin.

**CORS.** Keycloak answers a preflight from any origin, and on the actual response grants only an origin in the token's
`allowed-origins` (from the client's web origins); a request from another origin carrying such a token is refused (403).
Refusals (401, 403, 409, 429) carry the CORS header too, so the page can show the reason. The step-up 401 also
sends `Access-Control-Expose-Headers: WWW-Authenticate`, without which a browser page cannot read the challenge (or its
`max_age`) cross-origin. Tell it apart from an EXPIRED token: that 401 comes from Keycloak itself, before the profile
is checked, and carries no `insufficient_user_authentication` challenge - get a new token silently and retry. Record the application origin
as an admin-API client in your V-222574 (separate admin interface) assessment.


**The portal operations** (`stig-accounts`, capability `admin-api-profile=3`) let such a page do what otherwise needs an
operator: reset a person's authenticator or password, unlock, end sessions, request a card link, and show a read-only
status. Each is its own entry in `stig.admin-api.operations` and is off unless listed. On top of the profile's own
rules, `stig-accounts` itself refuses every portal operation (403) unless the token was issued to a client carrying
the profile whose list names that operation - an admin-console token is refused whatever its holder's roles - and
re-checks a write's authentication age (401 with the same challenge). The target must be an account the caller may
manage (every one of its groups one whose membership the caller manages) that is **no IdP administrator**: no
effective realm-management role, no group carrying one, and no group in the `/roles` tree at any depth (403, the
same answer as for no such account).

| Operation | Call | Effect | Answers |
|---|---|---|---|
| `reset-otp` | `POST stig-accounts/users/{id}/reset-otp` | removes the account's OTP credentials, adds `CONFIGURE_TOTP`. Until the person signs in again and enrols, the account's next sign-in is by password alone (followed at once by the enrolment): the page should pair it with `logout`, and the manager should confirm the person's identity out of band first | 200 `{"removed": n}`; 409 disabled, or no password (the account does not use OTP) |
| `reset-password` | `POST .../reset-password[?lifespan=]` | e-mails the address on record a link to set a new password (`UPDATE_PASSWORD`). Nobody sets a password through the page | 200 `{"email": "sent"}`; 409 disabled, no address, no password (use `setup-email`); 429 within 15 min; 502 mail failed |
| `unlock` | `POST .../unlock` | clears a temporary brute-force lockout (login failures). An account that is not locked: a no-op - its failure count is NOT reset (that would give a password guesser fresh attempts), no admin event | 200 `{"wasLocked": b}`; 409 disabled. On a realm with `permanentLockout` (the STIG default) a real lockout DISABLES the account, so `unlock` answers 409 and never releases it: re-enabling stays with realm administrators. `unlock` is useful on a realm with a temporary lockout |
| `logout` | `POST .../logout` | not-before now, every session ended (back-channel) | 200 `{"sessionsEnded": n}` |
| `link-cac` | `POST .../link-cac`, body `{}` or `{"edipi": "<10 digits>"}` | a link request (`stig_card_link`, `stig-present-card`), as `idp-admin.py link-cac` / `--edipi`: the holder presents the card at the next sign-in, under the present-card step's rules. Never a direct bind, never over an existing card | 200 `{"requested": true, "card": "any"\|"named", "days": 7}`; 409 disabled, has a card, a live link request already pending (an expired one is replaced), an invitation's live pending card, cannot sign in, card held elsewhere; 403 realm not set up for link requests |
| `unlink-cac` | `DELETE stig-accounts/users/{id}/cac` | the account's card, its pending card and any link request are removed, and every session ends (a session opened with the card does not outlive it) | 200 `{"unlinked": bool, "requestCleared": bool, "sessionsEnded": n}`; 409 nothing to unlink, an IdP administrator, a card-only account (no password and no identity-provider link: removing the card would leave no way to sign in; replace-cac cannot help either, since the holder cannot sign in to present a new card. The IdP's operators replace it with `idp-admin.py link-cac <user> --replace --bind-edipi --confirm-direct-bind`, typing the EDIPI at the prompt after verifying the card and its holder, or disable the account) |
| `replace-cac` | `PUT stig-accounts/users/{id}/cac`, body `{}` or `{"edipi": "<10 digits>"}` | a link request that may bind OVER the account's card (`stig_card_link` = `"<ms> replace"`). The old card keeps working until the holder presents the new one at the next sign-in; the present-card step then swaps it in one write and ends the account's other sessions | 200 `{"requested": true, "card": "any"\|"named", "days": 7, "replace": true}`; 409 no card to replace (use link-cac), the card it already holds, a request already pending, an invitation's pending card, disabled, cannot sign in, card held elsewhere, an IdP administrator |
| `status` | `GET .../{id}/status`, `GET stig-accounts/users/status?id=..` | read only; at most 60 calls per caller per minute (a page of up to 50 counts once): 429 | `{id, username, enabled, locked, passwordSet, otpEnrolled, cardBound, cardPending, entraLinked, canSignInWithoutCard, activeSessions}` (`canSignInWithoutCard`: a password, a non-blank Entra binding or an identity-provider link, the rule unlink-cac and replace-cac use for a card-only account; `entraLinked`: a federated link only); the list form `{"accounts": [...], "refused": [ids]}` |
| `enable` | `POST .../enable` | re-enables a disabled account (the mirror of `disable`). It does NOT clear brute-force failures (that is `unlock`). | 200 `{"enabled": true, "changed": true\|false}` (already enabled: no event); rate-limited per caller: 429 |
| `require-otp` | `POST .../require-otp` | adds `CONFIGURE_TOTP` when the account has no OTP credential and the action is not already there. | 200 `{"required": true, "changed": true\|false}` (nothing to add: no event); 429 |
| `temp-password` | `POST .../temp-password` | a server-generated temporary password (20 characters, every policy class, look-alikes left out), checked against the realm's own policy, set with `UPDATE_PASSWORD`. Never in a log line, an admin event or the audit: they record only that one was set. It replaces a password, or gives one to an account still being set up as a password account (nothing stored, no card, no provider tie, and recorded at create (`stig_signin_methods`) with `password`, or recorded with nothing at all: e.g. an invite whose set-up mail never arrived). Nothing recorded is allowed on purpose: accounts made before the attribute existed, or by the operator tool, carry none. A recorded value must be spelled exactly as create writes it (lower case); anything else is refused. A card-plus-password invite holds a pending card, so it stays refused until the card step is done; it never adds a sign-in method to a card-only or provider-only account. | 200 `{"password": "...", "updatePasswordRequired": true}` ONCE, with `Cache-Control: no-store`; 409 a disabled account, or one with no password that is card-only, provider-only or holds another credential; 409 if the policy refused every draw; 429 |
| `update-profile` | `POST .../profile`, body any of `{"firstName", "lastName", "email"}` | the username never changes. Names pass create's validation. The e-mail (the account's recovery channel, and the key a provider invite binds by) changes here only for an account still being set up (no stored credential of any kind, and no bound card) and tied to no identity provider (no binding, federated link, pending provider invite or pending card); a new address is set unverified. Otherwise it changes through the IdP team. The rate slot is claimed before the address is looked up, so probing addresses uses it up. A POST, not a PATCH: the admin REST's CORS preflight allows GET, PUT, POST and DELETE. The audit records which fields changed, not their values. | 200 `{"changed": [...]}`; 400 another field, a username, a non-string, a bad name or address, or an e-mail change on an account in use or tied to a provider; 403 the e-mail's domain is not the caller's; 409 the address belongs to another account; 429 |

Every portal write: at most 100 per caller and operation in any 60 minutes, x4 while the application's classroom mode runs (429), an optional `?reference=` (never
ten digits in a row, for every `stig-accounts` call: 400), one admin
event (`ACTION users/{id}/<op>`, representation `{"stig": "portal <op>", ...}`, a card masked to its last four digits)
and a `STIG-ACCOUNTS <op>` audit line. No answer carries an identifier beyond the account's id and username.
### Account operators: an application's account help without IdP administrator rights

`/operators/<app>-account-ops` (created by `idp-admin.py roles-setup` for every application with a `userManagerRole`)
lets its members use exactly `reset-otp`, `reset-password`, `unlock`, `logout`, `link-cac`, `unlink-cac`, `replace-cac`
and `status`, on accounts whose every group is in `/<app>/...`. Never on an IdP administrator, a `/roles` member,
another account operator, or an administrator of ANY application (an account holding the manager role named on any
`/operators/*-account-ops` group, its own application's or another's), and never `create`, `setup-email`, `membership` or `disable` (those stay with the user
managers). A member holds no realm-management role and is not an IdP administrator: no promotion, no credential reset.

- **Why a group of its own:** `/<app>/...` is the application's delegate's to write. If membership there (for example
  the app's MANAGER group) carried account authority, whoever holds the application's service credentials could make
  anyone an account operator. `/operators` sits outside every application tree and outside `/roles`, and no
  fine-grained permission may name it (the guard fails loudly on one). `operators`, `roles` and `*-account-ops` are
  reserved: no application or delegate may be configured with those ids.
- **Granted by an operator only:** `idp-admin.py account-ops-grant <user> <app>` (refused unless the account holds
  `<app>:<userManagerRole>`, is enabled and is not an administrator); `account-ops-revoke <user> <app>`.
- **The role is re-checked at every call:** `roles-setup` writes `stig.account-ops.requires = <client>:<ROLE>` (the
  application's manager role) on `/operators/<app>-account-ops`, and stig-accounts honours the membership only while
  the caller holds that role. Losing it ends the authority at once; a group without the attribute grants nothing. After
  installing an image with this check, run `roles-setup` so the attribute exists. The guard reports a group whose attribute is missing or names
  any other role (not fixed automatically; `roles-setup` restores it).
- **The guard, every run:** a member who became an administrator, was disabled, or no longer holds the app's role is
  reported (`STIG-ACCOUNT-OPS-VIOLATION`) and, with `--fix`, removed; so is any member of an `/operators/*` group whose
  application is no longer configured. It also reports, without changing it, any fine-grained permission over ALL
  groups or ALL users that a policy other than the administrators-only one holds.
- **Audit:** every call's `STIG-ACCOUNTS` line names the caller as `<user> (account-ops <app>)`.

### A person links their own card (self-service, off by default)

With the realm attribute `stig.accounts.card-self-service` = `true` (exactly; unset or anything else is off), an
application may send a signed-in person to `.../protocol/openid-connect/auth?...&kc_action=stig-present-card`. Keycloak
makes them sign in again (the step's max age is 0: password + OTP, or the identity provider), then asks for the card on
the card port. The card is validated exactly as a card sign-in validates it (chain, OCSP/CRL). Its EDIPI comes from the
certificate, never typed. Refused (nothing bound; Keycloak answers the application `kc_action_status=error`): the
switch off, an account that already has a card (replacing one is `replace-cac`), an IdP administrator, a card bound to
or reserved for another account. Logged as `request=self` in the `STIG-CARD-PRESENT-*` lines and the admin event.

## 10. First sign-in through an identity provider binds a pending invite (optional)

Off by default. With it on, a delegated user manager invites a person who signs in through the realm's external
identity provider (for example the organisation's Microsoft Entra tenant) WITHOUT copying the provider's object id: the
person's FIRST sign-in binds it.

**How to switch it on.** In the realm's first-broker-login flow, the `idp-link-by-admin-attribute` execution's
configuration gains `stig.pending-invite-domain` (the provider's UPN domain; empty = off) and optionally
`stig.pending-invite-max-age-days` (1..30, default 7), `stig.vouched-upn-attribute` (default `entra_vouched_upn`),
`stig.card-attribute` (default `cac_edipi`) and `stig.created-by-attribute` (default `stig_created_by`). Add an
identity-provider mapper copying the provider's principal-name claim (Entra: `preferred_username`, the UPN) into the
vouched-UPN attribute. Set the realm attribute `stig.accounts.entra-domain` to the same domain so `stig-accounts` can make
such invites. A malformed domain or max age switches the binding off (fail closed).

**When it binds.** Only after the usual checks passed (the configured provider alias and tenant, no mapper writing the
binding attribute, a vouched object id) and NO account carries that object id; then ALL of these, or the sign-in is
refused exactly as without the option:
- the vouched principal name is `local@<domain>` (the provider's UPN claim, never its e-mail claim);
- exactly one account has it as username or e-mail (case-insensitive);
- that account was invited FOR the provider: it carries the `entra_pending` marker (only `stig-accounts`' `"signIn":
  "entra"` sets it), its e-mail is in the domain, and it owes no password, OTP or passkey set-up - a password-type
  invite still in set-up is never claimed through the provider;
- it carries the delegate-creation marker, is enabled, has no binding, no stored credential and no card binding, and is
  at most the configured number of days old (Keycloak's creation time, the delegate marker's and the pending marker's;
  the oldest counts; any time in the future refuses).

**Guests are never bound.** A guest of the tenant (B2B from another tenant, e-mail one-time passcode, a Microsoft
account) carries the tenant's `tid` but its HOME sign-in name as `preferred_username`, which may well be in the domain.
Entra marks it with the `idp` claim (absent for the tenant's members, or naming the tenant itself) and the optional `acct`
claim (1 for a guest): map `idp` into `stig.vouched-idp-attribute` (default `entra_vouched_idp`) and `acct` into
`stig.vouched-acct-attribute` (default `entra_vouched_acct`; ask the provider to send that optional claim); a guest is refused. The binding also refuses unless the
mappers are pinned: EXACTLY ONE mapper in the realm writes the UPN attribute, and it is this provider's attribute importer
of `preferred_username`; the same for the idp attribute from `idp` and the acct attribute from `acct`. Only use a domain that is one of the tenant's VERIFIED domains - only then does the tenant own every
UPN in it.

The marker's value is fixed (`entra_pending` = `pending`), so tooling finds pending invites with an exact attribute search
(`q=entra_pending:pending`); their age comes from Keycloak's creation time and the delegate marker's.

**The binding stands even if a later step fails.** The binding is written during the first-broker step; if a later step
of the sign-in then refuses (the post-broker checks, an administrator's MFA, the session limit, the terms not accepted),
the account stays bound to that identity and the person simply signs in again. It is never bound to anyone else.

The binding happens once: a cluster-wide single-use slot per account admits one binding sign-in (a racing second one is
refused), and the binding sets the attribute and removes the pending marker, after which the account no longer
qualifies.

On success the binding attribute is set, the `entra_pending` marker removed, an admin event recorded (UPDATE USER,
attributed to the account, with the binding in its representation, which the concealment filter hides from
non-administrators) and `STIG-IDP-PENDING-INVITE-BOUND` logged. From then on the binding is fixed like an administrator-set
one: a different object id is refused. Nothing is ever created from a provider sign-in.

**Inviting.** `stig-accounts` `POST /users` takes `"signIn": "entra"`: the account gets only the terms required
action (no password or OTP set-up), no set-up mail (`setupEmail: none`), and the `entra_pending` marker; it is refused
(403) unless the address is exactly in the realm's `stig.accounts.entra-domain`. `setup-email` answers 409 for it.
The trust added: the provider's tenant owns its UPN domain, and a user manager's invite of that address is the
authorization; the identity is pinned on first use.

### Card accounts (`"signIn": "cac"`)

`stig-accounts` `POST /users` with `"signIn": "cac", "edipi": "<10 digits>"` creates an account whose card is bound at
creation, server-side: the extension writes the realm's card attribute (realm attribute `stig.accounts.card-attribute`,
e.g. `cac_edipi`; unset or malformed = no card accounts, 403). Only on create, for a brand-new account: a username or
e-mail already in use, or a card already bound to ANY account (the cac-identity-guard uniqueness rule; two concurrent
creates with one card cannot both pass), is a 409 with one generic message. Malformed EDIPI, or an `edipi` with another
`signIn`: 400. The account gets the terms action only, no set-up mail; `setup-email` answers 409. Every other rule of the
endpoint applies unchanged (the caller's groups, e-mail domains, the admin-API profile's step-up and `create` operation,
the hourly limit, which a 409 also spends). The EDIPI never appears in full in a log line, an admin event or the answer
(`******1234`). Binding a card to an EXISTING account stays with realm administrators (cac-identity-guard).

### A password and a card on one account (`"signIn": ["cac", "password"]`)

`stig-accounts` `POST /users` with `"signIn": ["cac", "password"]` (either order), `"edipi": "<10 digits>"` and an optional
`lifespan` creates a password account (the set-up mail, OTP enrolment and the terms, as for `"password"`) and records the
card as a **named link request**, the same state `link-cac` with an EDIPI leaves. The card is NOT bound at creation. It is
bound only when the holder, signed in with their own password and OTP, presents that very card at the present-card step
(within the request's days). Binding it at creation would let a delegate who named their OWN card hold a hidden second
way into a real person's working account. Refused (403) when the realm does not take card link requests. The answer
carries `"cardBinds"`. Either method then signs in (the browser flow offers the card and password + OTP as alternatives).

### Both on one account (`"signIn": ["entra", "cac"]`)

The create does NOT bind the card. It only NAMES it: `<card attribute>_pending` (e.g. `cac_edipi_pending`, admin-only and
concealed), reserved while live (no other create may name a card that is bound anywhere or named by a live invite: 409).
After the person's first provider sign-in has bound the provider identity, the required action `stig-present-card`
(register and enable it; `PresentCardRequiredAction`) asks them to present their card in the same session. Set
`STIG_CARD_PORT` to a second public port of the same listener (e.g. 8444, the host mapping it to the container's HTTPS port):
the step's form then posts there. A browser asks for a client certificate only during a TLS handshake and keeps its
connection to the main port, typically made without a certificate (a provider sign-in); the card port is a new
connection, TLS session and certificate decision, while the cookies (not port-scoped) keep the same authentication
session. Unset: the form posts to its own origin, and works only if that connection already carries the card. With a card port the page is the extension's own template
(`stig-present-card.ftl`): "Sign in with CAC/PIV" posts to the card port; "Continue without the card" posts to the page's
own origin, so a client network that allows only 443 out (which cannot reach the card port) can always go on; a small
script reaches the card port first and, only if that fails with a network error (refused, reset, unreachable), says the
network blocks the card step and points at continuing without it. There is no timeout: the probe is where the browser
asks for the certificate and the card for its PIN, which takes a person as long as it takes (a 10 s timeout used to fire
during the picker and report a block on a sign-in that then succeeded). After 10 s a neutral "still waiting" note says
what is going on; a card port that silently drops packets looks exactly like an open picker, so that case gets the
note, not the warning, until the browser itself gives up on the connection. A browser that scopes cookies by port (Chrome's "Origin-Bound Cookies" experiment)
would break the card port (no session cookie there); continuing without the card still works. The card is
validated exactly as a card sign-in validates it (trust, CA, validity, key usage, policy, revocation) and its identity
extracted by the realm's own X.509 mapping; it is bound only if that identity EQUALS the named value and no account holds
it. A different card, or one bound elsewhere, is refused (audited) and the named value cleared: the account stays
provider-only. That proves one human holds both - a delegate who names their OWN card for someone else's account gets
nothing, since the account holder cannot present it. No card reader: the person may skip (asked again at each sign-in);
after 7 days the named value is ignored, never bound, free for another invite, and the operator's tooling reports it.

The provider binding itself refuses an account with any card binding, and an account that already has a session
(signed into by any means before the provider link).

**Accepted risk, card-only creates (`"signIn": "cac"`):** the card IS bound at create. A delegate who names their own
card gets an account inside their own delegation and nothing more, attributed to them by `stig_created_by`; a victim's
card gives only the victim access.

`signIn` forms: absent (password, set-up mail; `lifespan` optional), `"password"`, `"entra"`, `"cac"`, or a list of
`entra` and/or `cac` in any order, each once. An empty list, a duplicate, `password` in a list: 400. A `lifespan` with
any form but password: 400 (there is no set-up mail to time).

The present-card step binds only when `stig.accounts.card-attribute` equals the browser flow's X.509 step's
`x509-cert-auth.mapper-selection.user-attribute-name`, and every X.509 step in that flow carries the same configuration
(else nothing is bound and `STIG-CARD-PRESENT-MISCONFIGURED` is logged). Log lines of the card sign-in, the issuer-CRL
check and the step never carry a full EDIPI (last four digits). Accepted risk: the generic 409 tells a delegate whether an
EDIPI is bound or reserved; it is capped by the hourly create limit and every attempt is logged with the caller.

### A card for an existing account (an administrator's link request)

The same step binds a card to an account that already exists (it signs in with a password and OTP, or through the
provider). This happens when an administrator writes a LINK REQUEST: `stig_card_link` = the request's epoch-ms
(admin-only and concealed; declare it in the user profile with `cac-identity-guard` `{"unique": "false"}`), plus the
required action on the account. The keycloak-cac VM tool's `link-cac` does both. A request is live for 7 days from
the time it was made, whatever the account's age. While it is live, the step runs at every sign-in, by any means,
until the person presents a card or the request expires. The card attribute is the browser flow's X.509 step's
mapping attribute, which must be pinned as above. `stig.accounts.card-attribute` is not needed, so card accounts
may stay off.

- With `<card attribute>_pending` also set, only that card binds, as for an invite.
- Without it, the card the holder presents binds.

The request counts only while the user profile declares `stig_card_link` with `cac-identity-guard` (realm
administrators only); otherwise the extension ignores it (`STIG-CARD-LINK-UNGUARDED`). An IdP administrator (any
effective realm-management role, or a member of `/roles` or a group beneath it), or an account recorded as one when
the request was made (`<ms> admin`), never binds "any card". That request is refused before the page is shown and
again at bind time, then cleared and audited. Only a named card binds.

A card is never bound if another account holds it, another account's pending value names it, or the account already
holds a different card. A bind or a refusal clears the request, and each is logged with `request=link`
(`STIG-CARD-PRESENT-BOUND` / `-REFUSED`, last four digits) and recorded as an admin event.

An "any card" request binds only in a sign-in where the person entered credentials: one that reuses the SSO session
(`AuthenticationManager.SSO_AUTH`) skips the step and keeps the request (`STIG-CARD-PRESENT-NEEDS-SIGNIN`). The card
is claimed (`stig-accounts-card:<realm>:<card>`, the key `stig-accounts` uses) before it is checked and bound.

**`/admin/realms/{realm}/stig-bindings/users/{id}`** (realm administrators only, 403 otherwise; refused under an
admin-API profile) writes identity bindings server-side. It sets `cac_edipi` or `cac_edipi_pending` (ten digits),
`stig_card_link` or `entra_oid`, and removes those or `stig_created_by`, with an optional `presentCard` add/remove
and a `reason`. It can also write a `profile` (username, e-mail, names, `enabled`, `emailVerified`, and the exact
required actions) without touching any attribute. A value held by another account answers 409; nothing else may be written (400). Its admin event shows
the card masked. Keycloak's admin event for `PUT /users/{id}` holds the account's attributes, even when the request
sent none, so any such update of a card account stores the full EDIPI there.

Possession is what makes this safe without the administrator ever typing the number: only the person who can sign
in to the account AND holds the card can attach it.

**EDIPIs in events and logs.** A card sign-in's login event never carries the card's identity: until an account is
matched, its `username` detail (and the attempted username the login page may echo) is `card:******NNNN#xxxxxxxx` - the
last four digits and an 8-hex keyed hash (HMAC-SHA-256 under the realm's active HMAC key), so repeated attempts by one card
correlate without the number; once an account is matched, it is that account's username. The certificate subject the event
records (`x509_cert_subject_distinguished_name`) has its EDIPI masked the same way. The HTTP access log records the request path WITHOUT its query string (`%m %R %H`; `%U` would keep the query string), and
no raw Referer (it can carry one): the extension records it sanitised instead (V-222447), `STIG-REFERER ip=<client> METHOD
<path> referer=<scheme>://<host>[:port]<path>` (no query, fragment or user info; digits masked; the same client, method and
path as the access log line, for correlation; `STIG_REFERER_AUDIT=sanitised`, required by `verify`, which fails on ANY `STIG_REFERER_AUDIT=off` in the deployment
config; at runtime the extension logs `STIG-REFERER-AUDIT on|OFF` at start-up (WARN when off) and publishes
`referer-audit=sanitised|off` in the allowlist gate's operationalInfo, which the live `verify` (`server.referer_audit`)
reads. Not covered: a request matching no JAX-RS resource (a 404 route) or a static resource outside JAX-RS): an admin search such as `users?q=cac_edipi:<EDIPI>` would otherwise write the number to the
log. Admin-API query strings of ALLOWED requests are audited instead by the extension, `STIG-ADMIN-QUERY realm user client
METHOD path?query`: a `q=` naming a concealed attribute anywhere (as decoded by the extension or by Keycloak, quotes and
case ignored) is logged as `q=<concealed>`; a parameter named after, or naming, a concealed attribute gets `<concealed>`; a
value that does not decode cleanly gets `<concealed>`; every other run of four or more digits becomes `####`. A refused request is logged by its refusal line,
without the query. Card labels use a dedicated subkey derived from the realm's
active HMAC key (`stig-card-label-v1`): activating a new HMAC key changes every label, so correlation holds within one
key's lifetime. **Never enable DEBUG (or TRACE) for
`org.keycloak.authentication.authenticators.x509` or `org.keycloak.services.x509` in production**: Keycloak's own debug
lines print certificate subjects and identities. Keep those categories at INFO or above (e.g.
`KC_LOG_LEVEL=INFO,org.keycloak.authentication.authenticators.x509:info,org.keycloak.services.x509:info`).

### The CAC sign-in through the card port

With `STIG_CARD_PORT` set, the X.509 step itself uses the card port too: when the request carries no client certificate
- typically because the browser reuses a connection to the main port made without one (a page load, an attempt with
another method) - it does not silently fall through. It shows `stig-card-signin.ftl`: "Sign in with CAC/PIV" re-runs
this step on the card port (its refresh URL there: a new connection and TLS handshake, which asks for the card; the
same cookies, so the same sign-in), and, where the step is an ALTERNATIVE, "Use another sign-in method" posts `cancel`
to this step on the page's own origin and the flow goes on to the password / identity-provider methods. The same script
probes the card port first in the same way: "blocked" only on a network error, the "still waiting" note after 10 s. On the
card port without a certificate (the prompt declined) it says so (`STIG-CARD-SIGNIN-NO-CERT`). A browser that already
presents the card on the main port signs in as before, without the page. The page also lists the realm's identity providers
(`social.providers`, as the stock login page does) under their display names, below an "or" divider, so a person who
signs in with one (e.g. Microsoft Entra ID) goes straight there; "Use another sign-in method" remains, link-styled and
last, for the password and other methods. It is the page's only "other method" control: where it is offered, the
layout's own "Try Another Way" is hidden (it leads to the same alternatives, and the next page - the password form -
still carries it); where it is not (no other step in the step's own flow), Keycloak's stays as the way on. Both templates carry their own small style block: `[hidden]` must beat the
theme's alert `display` (PatternFly's alert class sets one, which overrides the browser's `[hidden]` rule - before this,
the "blocked" warning showed on every load of the page), and the spacing and divider do not depend on the login theme.
`keycloak-cac/tests/card-signin-browser.sh` checks the labels, the spacing at 1440 and 360 px and the blocked/waiting
behaviour in Chromium. It is offered only where the step is an
ALTERNATIVE with another enabled step in its flow.

Two limits to know:

- **`hasOtherMethod` reads only the step's own flow, one level deep.** "Use another sign-in method" is offered when the
  X.509 step is an ALTERNATIVE and any other execution in its parent flow is not DISABLED. It does not model hand-built
  flows: a sibling sub-flow that is itself enabled but whose own steps are all DISABLED still counts as "another method"
  (the button is shown and leads nowhere useful), and a REQUIRED sibling counts too, although it is not an alternative
  to the card (Keycloak ignores ALTERNATIVE executions beside a REQUIRED one). The flows `kcstig.py` builds have neither
  shape; after editing a browser flow by hand, check that the card page offers the button only when there is somewhere
  to go.
- **A CAC-only realm with a visible, enabled identity provider is not CAC-only in practice.** The provider list is
  rendered whatever `cardOther` is - as on the stock login page, every enabled identity provider not marked "Hide on
  login page" is a button, and following it signs in without a card. For a realm meant to be card-only, disable its
  identity providers, not just the flow's other steps. "Hide on login page" only removes the button: an enabled
  provider is still reachable through Keycloak's broker endpoint (`/realms/<realm>/broker/<alias>/login`) from any
  sign-in in progress, and through `kc_idp_hint` where a flow has an Identity Provider Redirector step.

### An administrator with no second factor after an identity-provider sign-in

`stig-admin-second-factor-required` refuses such an administrator with a policy page (`stig-admin-second-factor.ftl`:
"Administrators must sign in with their CAC, or enroll an authenticator app first", with a link that restarts the sign-in
where the CAC is offered). It is a challenge, not a failure: a policy refusal after a successful identity-provider
sign-in is not a wrong credential and never counts toward brute-force lockout. (In the password flow the refusal still
looks like a wrong password, so it never confirms that the password was right.)

### An identity provider's own MFA as the second factor (optional, off by default)

A post-broker sub-flow may let a trusted tenant's MFA stand for the enrolled second factor. The condition
`conditional-stig-idp-mfa-unproven` gates a CONDITIONAL sub-flow that every sign-in through the provider reaches.
Inside it, a nested sub-flow refuses an administrator (`conditional-stig-administrator`) who has no enrolled factor
(`stig-admin-second-factor-required`), and then `auth-otp-form` asks for the OTP. For anyone else with none, the
form is expected to offer enrollment: an assumption about Keycloak, not yet tested in a post-broker sub-flow. When the condition does NOT match, the whole sub-flow is skipped for that sign-in. An earlier placement,
still accepted, puts the condition after `conditional-stig-administrator` in an administrators-only sub-flow, before
`stig-admin-second-factor-required` and `auth-otp-form`. It reads the **validated ID token of that sign-in** from the
brokered context (never a user attribute, which an earlier sign-in, an administrator or a mapper could have written)
and accepts only when every one of these holds:

- the configuration names at least one tenant id (`stig.idp-mfa.trusted-tenants`, GUIDs) and the sign-in came through
  its provider alias (`stig.idp-mfa.idp-alias`, default `entra`);
- `tid` is a trusted tenant; the user is the tenant's member (no `idp` naming anything but the tenant, no `acct` but 0);
- `amr` is an array of method names containing an accepted one (`stig.idp-mfa.accept-amr`, default `mfa`), or an
  optional `acr` / `acrs` allow-list matches (`stig.idp-mfa.accept-acr`, default empty: acr never counts).

Anything else - no or a malformed configuration, another provider or tenant, a guest, a missing or malformed claim,
no token, an error - matches, and the sign-in meets the second factor: an administrator needs the enrolled one (or is
refused), and anyone else enters an OTP (or, as expected but not yet tested, enrolls one). Every decision is one audit line,
`STIG-ADMIN-SECOND-FACTOR-IDP-MFA accepted|refused realm=... user=... idp=... reason=... amr=[method names]`,
and event details `stig_idp_mfa`, `stig_idp_mfa_reason`, `stig_idp_mfa_amr` on the
sign-in's LOGIN / LOGIN_ERROR event; the evidence is kept in the authentication session's notes (`stig.idp-mfa*`),
never on the user. `kcstig.py verify` reports the placement and configuration as `idp.admin_mfa_trust` (V-222523).

**Microsoft Entra and `amr`.** A v2.0 ID token carries `amr` only when the app registration requests it as an optional
claim; Microsoft lists `amr` among the claims "always included in v1.0 tokens, but not included in v2.0 tokens unless
requested", and only the v1.0 discovery document lists `amr` in `claims_supported`. Where the registration cannot be
changed, broker Entra through its v1.0 endpoints (issuer `https://sts.windows.net/<tenant>/`, `/oauth2/authorize`,
`/oauth2/token`, `/discovery/keys`); a v1.0 ID token names the user in `upn`, not `preferred_username`, so the
username, member-filter and vouched-UPN mappers read `upn`. Without `amr`, every decision is `refused reason=no amr
claim`: it fails closed. Relying on the tenant's MFA is a risk decision for the ISSO: the tenant's Conditional Access
policies, not this IdP, decide what "mfa" means there.

**How fresh the MFA is.** `amr` says how the person authenticated to the provider's session, not that they did so just
now: a sign-in that Entra satisfies from its own SSO session carries the `amr` of that earlier authentication. The
Entra provider that keycloak-cac's `idp-admin.py entra` configures sends `prompt=login` on every request, asking
Entra to authenticate the person again rather than answer from its session. Whether Entra also asks for MFA again is
the tenant's Conditional Access decision, so `amr` can still name an MFA done earlier. That provider does not pass
`max_age` on ("pass max_age" off), and Entra's v1.0 endpoint is not documented to honour it. A provider configured
without `prompt=login` leaves how recent the MFA is to the tenant's Conditional Access **sign-in frequency** for this
app alone. Record that setting with the risk decision; to bound it from this side, an administrator client can demand
re-authentication itself (for example Keycloak's own step-up), which this condition does not do.


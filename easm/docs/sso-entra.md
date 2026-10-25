# Single sign-on with a corporate directory (Entra ID / any OIDC)

Aether has two doors. The **password door** is the local account each user was given (`easm/auth.py`). The
**directory door** is OpenID Connect against Microsoft Entra ID, Azure AD, Okta, Keycloak or any other OIDC issuer
(`easm/sso.py`). Turning on the second one does not switch off the first: the sign-in page shows
"Sign in with \<label\>" above the user name and password fields, and both keep working.

The flow is the **authorization code flow with PKCE** (S256). Aether never sees and never stores the user's directory
password — the browser authenticates at the issuer's own page, and Aether only ever receives an authorization code
that it redeems for tokens.

---

## 1. Enable it in five minutes

1. **Connectors page → Access & Identity → Single sign-on → Turn on.** (The switch is `sso_enabled`; the connector is
   listed even while it is off so it can be configured first.)
2. Pick the directory (Entra ID, AD FS, Okta, Keycloak, other OIDC) and fill in **three things**: the directory
   address, the app's **client ID** and **client secret**. For Entra any of these works in one field — the verified
   tenant domain (`contoso.onmicrosoft.com`), the Directory (tenant) GUID, or the full
   `https://login.microsoftonline.com/<tenant>/v2.0` issuer; AD FS takes the farm URL and adds `/adfs` itself.
   Section 3 walks through the app registration that produces the other two.
3. If the directory's TLS certificate comes from your internal CA (normal for AD FS), paste or upload that CA
   certificate in the same card. Do not switch TLS verification off instead.
4. Press **Test connection**. A green result means Aether read the issuer's discovery document and its signing keys,
   and it prints the exact **redirect URI** the app registration must accept. It uses no credential and signs nobody
   in — read the wording on the card for what was actually proven. "Answered — finish setup" means the provider
   replied but something on our side is missing; the line under it names what.
5. **Save configuration**, open the sign-in page in another browser (or private window), and sign in with a directory
   account. The first successful sign-in creates the console account as the default role (viewer).
6. **Users page** — the new account appears with a *Directory* pill. Promote it there, or let a group mapping do it.

Everything else the older form asked for is a default you can leave alone, under **Advanced** on the same card:
who may sign in (group / domain gates, role for a new account, whether the account is created on first sign-in), the
button label, the scopes, and TLS verification. Nothing there is required to get the door working.

While the issuer, the client ID or the client secret is missing, the sign-in page shows **no** directory button: a
button that can only bounce the user back with an error is worse than no button. Without a secret Aether would send
the browser to Entra and then have the token endpoint refuse the code back.

---

## 2. What happens on a sign-in

| Step | What Aether does | What it protects against |
|---|---|---|
| 1 | `GET /api/easm/auth/sso/start` builds the authorize URL with a fresh `state`, `nonce` and PKCE `code_verifier`, and stores all three in the `sso_state` table (10-minute TTL) | nothing can be forged later; the verifier never leaves the server |
| 2 | the browser authenticates at the issuer and returns to `GET /api/easm/auth/sso/callback?code&state` | the `state` row is **deleted as it is read**, so a callback URL cannot be replayed, and an expired attempt is gone |
| 3 | the code is redeemed at the issuer's token endpoint with the verifier and the client secret | a stolen code is useless without the verifier held by this browser's attempt |
| 4 | the `id_token` is verified against the issuer's JWKS: signature, `iss`, `aud`/`azp`, `exp`/`nbf` (±120 s clock skew), `sub`, the `nonce` from step 1, and `at_hash` when an access token came along | a token minted for another app, another issuer, or an old login attempt is refused |
| 5 | the domain and group rules are applied (section 4) | being known to the directory is not the same as being allowed here |
| 6 | the account is found or created, a normal Aether session cookie is issued, and the browser lands on the page it came from | the session is the same hardened cookie (`HttpOnly`, `SameSite=Strict`, only its SHA-256 in the database) a password sign-in gets |

Signature verification accepts **RS256/RS384/RS512 and ES256/ES384/ES512 only**. `none` and every HMAC algorithm
(`HS256`, …) are refused outright, so a tampered header cannot make a token "verify" against a public key from the
JWKS. The discovery document and the JWKS are cached for 10 minutes; a key id that is suddenly unknown triggers one
refresh before the token is refused, which covers an issuer key rotation mid-sign-in.

Every outcome is written to the **Audit log** page with the *single sign-on* marker: the sign-ins that succeeded, the
accounts that were provisioned, and each refusal with its reason and the subject claim.

---

## 3. Entra ID app registration

**Portal → Identity → App registrations → New registration.**

1. **Name:** anything the users will recognise — the sign-in button shows the *Button label* setting, not this name.
2. **Supported account types:** *Accounts in this organisational directory only* (single tenant) is the usual choice.
3. **Redirect URI (Web)** — paste the string the connector's **Test connection** prints. For the default local
   deployment that is:

   ```
   http://127.0.0.1:8770/api/easm/auth/sso/callback
   ```

   Entra accepts `http://127.0.0.1` and `http://localhost` for a native/Web app without TLS, which is what makes the
   plain-HTTP container usable. **The URI must match character for character**, including the port — a mismatch is
   `AADSTS50011`, and the only place to fix it is this field. If Aether sits behind a proxy or a different host name,
   set `EASM_PUBLIC_URL` to the address users open (section 6) and register *that* callback instead.
4. **Certificates & secrets → New client secret.** Copy the **Value** (not the Secret ID) into *Client secret*. Note
   the expiry: an expired secret fails at step 3 with `AADSTS7000215`.
5. **API permissions → Add permission → Microsoft Graph → Application permission → `Group.Read.All` → Grant admin
   consent.** This is only needed if you use a group gate; without it the `groups` claim is not emitted and a group
   gate refuses everyone.
6. **Token configuration → Add optional claim → Token type: ID → claim: `groups`.** Without this the ID token carries
   no group membership, even with the permission granted.
7. **Manageable by:** the Aether operators who may change the connector need the *Application administrator* role on
   this registration; they do not need any directory-wide rights.

Now the values to paste into the connector:

| Connector field | Example |
|---|---|
| Directory address | `contoso.onmicrosoft.com`, `8f2c…e91f`, or the full `https://login.microsoftonline.com/8f2c…e91f/v2.0` |
| Application (client) ID | `0f6b…d4a2` |
| Client secret | the Value from step 4 |
| Scopes | `openid profile email` |

Use the **tenant GUID** (or the verified domain) in the issuer, not `common` or `organizations`. Aether compares the
`issuer` inside the discovery document with what you configured and refuses on a mismatch, and the shared endpoints
answer with a `{tenantid}` template instead of a concrete URL. Both discovery documents are fetched over TLS from
`<issuer>/.well-known/openid-configuration`, so the tenant GUID is also what pins the tokens to your directory: a
token from another tenant fails the `iss` check.

---

## 4. Who is allowed in

All three rules are optional and combine with AND.

| Setting | Effect |
|---|---|
| **Allowed e-mail domains** | the `email` / `preferred_username` / `upn` / `userPrincipalName` domain must be one of the list. A token with no domain to check is refused, not waved through. |
| **Groups allowed to sign in** | the `groups` claim must contain one of these values — group **object IDs** are what Entra puts in the claim, names work if your issuer sends them. Compared case-insensitively. |
| **Create an account on first sign-in** (`sso_auto_provision`) | on: a person who passes the gates gets a console account with the *default role*. off: an administrator must create the account first, and the sign-in of an unknown person is refused and audited. |

**Groups that get the analyst / admin role**: matched on every sign-in, so a directory group change promotes the user
next time they sign in. An empty or missing `groups` claim never **demotes** anyone — a role an admin set by hand on
the Users page survives a sign-in that carried no groups.

A group gate that cannot be evaluated is a **refusal, never a guess**. Entra omits the `groups` claim when a user is in
too many groups and instead sets `hasgroups`; Aether then says so and refuses, because silently passing that case
would hand the console to someone the operator excluded.

**Identity, not name.** The durable key for an account is `(sso_issuer, sso_subject)` — the directory's object id, not
the user name. Consequences worth knowing:

- A directory account that is renamed or re-created with the same name does **not** pick up the old console account's
  role or history. The sign-in is refused with `409` and the audit row shows the collision.
- If a local account already has that name, nothing is merged into it. An admin links them deliberately:
  **Users → Link identity** (the refusal message and the audit row both print the `subject` to paste). Unlinking an
  identity from an account that has no local password disables it, because then it could not sign in at all.
- The user name is derived from the directory's own sign-in name, domain included
  (`per.kh@contoso.com`), falling back to `sso-<first 12 hex of the object id>` when the token carries nothing usable.

---

## 5. The two doors side by side

- A directory-provisioned account has **no password**. Its password column holds an unusable value, so no local
  sign-in can ever succeed against it — not through a typo, not through a brute-force attempt.
- To give such an account a password too, an admin uses **Users → Set local password**. It behaves like any new
  account: a temporary password shown once, forced change at the next sign-in, whichever door they then use.
- The account's role, sessions, disable switch and audit rows are ordinary Aether account data. Disabling it stops both
  doors.
- Signing out clears the Aether session only. Entra's session in that browser stays signed in, so the next
  "Sign in with Entra ID" click goes straight back in. Locking a laptop is the control that matters here; a
  front-channel logout from Aether is not implemented.
- **A door opened while signed in comes back as the same person.** `/start` is a public route, but a browser that
  already holds a session sends its cookie, so the `sso_state` row records who opened it. If the directory then
  vouches for a *different* account, the callback refuses with `this sign-in was started by a different account than
  the directory vouched for` instead of replacing one account's session with another person's. An anonymous browser is
  not affected, and just-in-time provisioning still creates the account there.

---

## 6. Deployment notes

- **Behind a proxy or a different host name:** set `EASM_PUBLIC_URL` (e.g. `https://easm.example.com`). It decides the
  redirect URI Aether sends and therefore what the app registration must list. Register the value it prints under
  *Test connection* and keep them in step.
- **TLS verification** (`sso_verify_tls`) is on. Turning it off allows an issuer behind a self-signed certificate, and
  weakens the door — prefer adding the CA instead.
- **Sessions** are the normal Aether sessions: `EASM_SESSION_HOURS` (8) and `EASM_SESSION_IDLE_MINUTES` (60). A SSO
  sign-in refreshes `last_login_at` like a password sign-in does.
- **The client secret is stored encrypted at rest** with the rest of the connector credentials (Fernet key,
  `EASM_SECRET_KEY`) and is masked everywhere it could be read back. Losing that key means pasting the secret again.
- **Rate limiting** applies to the password door; the directory door is authenticated by the directory. Refused SSO
  sign-ins are still audited with their IP, and a refusal never produces a session.

---

## 7. Troubleshooting

| What the sign-in page says | What it means |
|---|---|
| `Single sign-on is not configured: Directory address is empty — …` (or *Application (client) ID is empty*, or *No client secret is stored…*) | the connector is on but incomplete — finish the fields, or the button stays hidden until it can work |
| `Issuer URL must start with https:// (a plain http:// issuer is only accepted on localhost, …)` | the derived issuer came out as `http://` for a host that is not this machine — a directory on a routable address has to be reached over TLS |
| `Cannot reach the identity provider: discovery failed …` | the container cannot reach `login.microsoftonline.com` (DNS/egress), or the issuer URL is wrong — `docker exec aether-easm python -c "import urllib.request;print(urllib.request.urlopen('<issuer>/.well-known/openid-configuration',timeout=15).read()[:200])"` shows which |
| `discovery document says issuer '…', not the configured '…'` | you configured `common`/`organizations`, or the wrong tenant — use `https://login.microsoftonline.com/<tenant-guid>/v2.0` |
| back at the sign-in page with no error, and Entra shows `AADSTS50011` | the redirect URI in the app registration is not exactly what *Test connection* prints |
| Entra shows `AADSTS7000215` or the test says the token endpoint refused the code | wrong or expired client secret |
| `the token carries no groups claim…` | a group gate is set but the app registration has no `groups` optional claim / no `Group.Read.All` admin consent (section 3, steps 5–6) |
| `this account is in more groups than the token carries…` | Entra dropped the claim (`hasgroups`) — narrow the group list, or gate that user through a role group instead |
| `your domain 'x' is not in the allowed list` / `you are not a member of a group allowed to sign in` | the gate worked as configured; the audit row carries the subject claim |
| `a local account named '…' already exists. Ask an administrator to link…` | name collision — nothing was merged. Use **Users → Link identity** with the printed subject |
| `this sign-in attempt is not one we started…` | the attempt is older than 10 minutes, was already used, or the browser came back on a different tab — start again |
| `the account had no password of its own, so it has been disabled` | an admin unlinked the directory identity from an SSO-only account — set a local password if it should keep signing in |

Refusals, provisionings and sign-ins are all in **Audit log** with `via = single sign-on`; filter by the person's
address or e-mail to see exactly what a given attempt carried.

---

## 8. Other issuers

Nothing in `easm/sso.py` is Entra-specific once discovery works. The *Directory address* field takes whatever that
directory actually calls itself, and the card shows the issuer Aether will use beside it — if the two differ, the
preview says "Issuer used:".

- **Okta:** type `acme.okta.com/oauth2/<auth-server-id>` (the custom authorization server, not the org root) — a bare
  host is taken as `https://<host>`. Add the callback URI to the sign-in method of the OIDC app. Groups come from a
  group claim you add to the claims policy.
- **Keycloak:** type `keycloak.internal/realms/<realm>` — discovery is
  `/realms/<realm>/.well-known/openid-configuration`. Create a **confidential** client with PKCE allowed and the
  callback URI in its Valid redirect URIs; map group membership into the ID token with a client scope mapper.
- **AD FS:** type the farm URL (`adfs.contoso.com`) and `/adfs` is added for you; `allatclaims` is added to the scopes
  so the `groups` claim arrives as names rather than only object SIDs.
- Any issuer that only offers HMAC or only `none` for the `id_token` is refused: check
  `id_token_signing_alg_values_supported` in its discovery document before blaming the config.

A typed address is quoted before it is put into a Microsoft URL, so `contoso.com/../evil` becomes one path segment on
`login.microsoftonline.com` rather than a second host or a hand-made path.

---

## 9. Testing the door without a directory

The whole round trip can be exercised against an OIDC provider running on the test machine — no tenant, no
certificate. Two rules make that possible without weakening production:

- A `http://` issuer is accepted **only** when its host is `localhost`, `127.x.x.x`, `::1`, `0.0.0.0` or
  `host.docker.internal`. Every other issuer must be `https://`.
- Discovery results are held to the same bar: a `http` endpoint is used only when *both* the configured issuer and that
  endpoint are loopback. A local provider whose `token_endpoint` points at a routable host is refused, so the exception
  cannot be used to downgrade one leg of the flow.

This is safe because the checks that protect the code flow do not depend on TLS: PKCE (S256) binds the code to this
browser's attempt, `state` is single-use and deleted as it is read, and the `id_token` is verified against the
provider's JWKS with `iss` / `aud` / `nonce` / `at_hash` all enforced. TLS is what keeps the code off a wire; on
loopback there is no wire.

For a container, `host.docker.internal` (Docker Desktop) or `http://127.0.0.1:<port>` from inside the container is the
address the provider must be reachable at — and the callback URI you register with it must be the one *Test connection*
prints for *this* deployment (`EASM_PUBLIC_URL` decides it, section 6).

Signing in from a browser that already holds an Aether session is covered by the same-account rule in section 5, so
testing the door while logged in as someone else refuses rather than switching identity.

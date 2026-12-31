# Changelog

## [0.3.1]

- A redirect URI with a space, a control character, a backslash, a direction mark or user information is refused.
- Direction marks, controls and zero-width spaces are taken out of client names, and the consent screen says that a self-registered client is unverified and where access goes.
- A code presented again revokes what it granted.
- Repeated wrong client secrets are answered 429 for ten minutes.
- One address keeps at most ten registrations that never connected: the next one replaces its oldest.
- A token or revocation write waits for an abandoned lock to expire rather than writing past it.

## [0.3.0]

- A host may declare scopes on top of `read` and `write` (`Configuration`'s `scopes`): each is listed in discovery, granted when a client asks for it, and shown on the consent screen with its sentence. `Scope::currentAllows()` holds a token to one.

## [0.2.1]

### Security

- An access token is now honoured by REST requests only. Update as soon as possible.
- The consent screen refuses a request that carries an access token.
- Nothing is redirected to a client before the visitor has signed in with an account allowed to connect applications: such an account is now shown a page where it was redirected with `access_denied`.

## [0.2.0]

- Clients may identify themselves with the URL of a metadata document (OAuth Client ID Metadata Documents), which the MCP specification of 2026-07-28 recommends over dynamic registration. Follows `registrationOpen` unless `Configuration::$clientDocumentsOpen` says otherwise; `Names::$clientHostFilter` decides on hosts.
- The package now requires `ext-curl`, used to fetch those documents safely. Nothing is fetched through an HTTP proxy, which would resolve names itself.
- Dynamic client registration still works. The specification deprecates it.

## [0.1.0]

First release: the OAuth 2.1 server of MCP Connector, as a library.

- Authorization code flow with mandatory PKCE (S256), refresh token rotation with replay detection, token revocation (RFC 7009), dynamic client registration (RFC 7591) with a rate limit and a cap, discovery documents (RFC 8414, RFC 9728).
- Bearer authentication on `determine_current_user`, limited to the routes the host lists.
- `Configuration` carries what the host decides (REST namespace, protected resource, capability, whether registration is open); `Names` carries the names of the options, transients, cron hook, nonce action and filters. A host that already ran this server passes the names it always used, so the clients, tokens and schedule of an existing site carry over.
- Version arbitration between several copies of the package on one site (`bootstrap.php`).

# Security policy

## Supported versions

The latest minor release receives security fixes. Older ones do not.

## Reporting a vulnerability

**Please do not open a public issue.** Use GitHub's private reporting — Security → Report a vulnerability — on this repository.

Useful in a report: the package version, the WordPress and PHP versions, what an attacker gains, and the smallest sequence of requests that demonstrates it. You can expect an acknowledgement within three working days and an assessment within ten.

## Threat model

This package is an authorisation server. **A client acting within the permissions of the user who authorised it is the feature; anything that exceeds them is a vulnerability.** In scope:

- **Grant forgery**: an access token without the deliberate consent of a user who holds the required capability, a CSRF against the consent screen, a code delivered to a redirect URI its client did not register, PKCE bypassed or downgraded to `plain`.
- **Token theft becoming persistent access**: anything that defeats refresh token rotation, or leaves a token valid after its user lost the capability or was deleted.
- **Scope escape**: a `read` grant doing what only `write` allows.
- **Secrets in the clear**: client secrets are stored as password hashes, tokens and codes as SHA-256 digests.
- **Open registration** abused beyond the rate limit and the cap.
- **Server-side request forgery** through the URL of a client metadata document.

## What the code does about it

- PKCE S256 is mandatory; `plain` is neither advertised nor accepted.
- The consent screen is a form with a nonce: registration is open by design, so a client identifier costs one unauthenticated request.
- Redirect URIs match exactly. The one exception is the port of a loopback address, for a client described by a metadata document (RFC 8252 section 7.3). Query arguments of a redirect are encoded explicitly.
- A client metadata document is fetched only for a signed-in user who may approve clients, never at the token endpoint. The host must resolve to public addresses only, the connection goes to those very addresses, redirects are not followed, and size and time are bounded. Without cURL and TLS, which this pinning needs, or when the request would go through an HTTP proxy (`WP_PROXY_HOST`), which resolves names itself, nothing is fetched.
- The consent screen shows the host that serves the document, and warns when the client runs on the user's own computer.
- Authorization codes are deleted before they are validated: a failed PKCE attempt still spends the code.
- The capability is checked again at each token exchange and refresh.
- A bearer token alone reaches only the routes the host listed; every other REST route refuses it.
- Tokens live in options, not transients, so a cache flush does not sign every client out.
- Changes to the client and token options are serialised by a lock.

# pollora/oauth-server

An OAuth 2.1 authorization server for WordPress, as a library. It works on a classic WordPress install, on Bedrock and on Pollora: nothing here assumes where WordPress or its content directory lives, and every URL comes from `home_url()` and `rest_url()`.

It is the server that [MCP Connector](https://github.com/Pollora/McpConnector) uses to let Claude and other remote clients connect to a site.

- Authorization code flow with **mandatory PKCE (S256)**; `plain` is neither advertised nor accepted.
- **Refresh token rotation** with replay detection: reusing a spent refresh token revokes the whole family.
- Token revocation (RFC 7009), **dynamic client registration** (RFC 7591) with a rate limit and a cap, discovery documents (RFC 8414 and RFC 9728).
- Bearer authentication on `determine_current_user`. A token alone reaches only the REST routes you list.
- Client secrets are stored as password hashes, tokens and codes as SHA-256 digests.

## Install

```bash
composer require pollora/oauth-server
```

A plugin that bundles the package requires its bootstrap itself, so that the newest copy on the site serves every class whatever the loading order:

```php
require_once __DIR__ . '/vendor/pollora/oauth-server/bootstrap.php';
```

## Use

```php
use Pollora\OAuthServer\Configuration;
use Pollora\OAuthServer\OAuthServer;

$server = new OAuthServer(new Configuration(
    restNamespace: 'my-plugin/v1',                    // token, revoke and register live here
    resourceUrl: fn () => rest_url('my-plugin/v1/mcp'), // the protected resource, announced in discovery
    resourceRoute: 'my-plugin',                       // a 401/403 there tells the client where to authenticate
    tokenRoutes: ['my-plugin'],                       // the only REST routes a token alone may reach
    capability: fn () => 'edit_posts',                // who may approve a request and keep a token
    registrationOpen: fn () => true,                  // whether clients may register themselves
));

$server->register();
```

`capability` and `registrationOpen` are closures because they follow settings an administrator can change: they are asked at each request.

The URLs a client needs are served at `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` and `/oauth/authorize`, and in the REST namespace you chose (`/token`, `/revoke`, `/register`, plus mirrors of the two discovery documents for hosts that intercept `/.well-known/`).

### Reading the current grant

```php
use Pollora\OAuthServer\Scope;

Scope::currentAllowsWrite(); // true for a session, or for a token granted `write`
```

### Names

`Names` holds the options, transients, cron hook, nonce action and filters. The defaults (`pollora_oauth_*`) suit a new site. A plugin that already ran its own server passes the names it has always used, so that the clients, tokens and schedule of an existing site carry over:

```php
new Configuration(..., names: new Names(clientsOption: 'my_plugin_oauth_clients', /* ... */));
```

The filters are `maxClientsFilter` (cap on self-registered clients, default 100) and `rateLimitFilter` (`['limit' => 20, 'window' => 3600]`).

### Administering clients

```php
$server->clients()->create('My app', ['https://app.example/cb']);
$server->clients()->all();
$server->tokens()->liveAccessTokenSummaries();
```

## Security

See [SECURITY.md](SECURITY.md). The invariants that matter (PKCE S256 only, nothing stored in the clear) are checked in CI.

## License

MIT.

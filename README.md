# pollora/oauth-server

An OAuth 2.1 authorization server for WordPress, as a library. It works on a classic WordPress install, on Bedrock and on Pollora: nothing here assumes where WordPress or its content directory lives, and every URL comes from `home_url()` and `rest_url()`.

It is the server that [MCP Connector](https://github.com/Pollora/McpConnector) uses to let Claude and other remote clients connect to a site.

- Authorization code flow with **mandatory PKCE (S256)**; `plain` is neither advertised nor accepted.
- **Refresh token rotation** with replay detection: reusing a spent refresh token revokes the whole family.
- **Client metadata documents** (CIMD): a client identifies itself with an https URL, as the MCP specification of 2026-07-28 recommends. Nothing to register.
- Token revocation (RFC 7009), **dynamic client registration** (RFC 7591) with a rate limit and a cap for older clients, discovery documents (RFC 8414 and RFC 9728).
- Bearer authentication for REST requests only: on any other request a token is ignored. A token alone reaches only the REST routes you list.
- Client secrets are stored as password hashes, tokens and codes as SHA-256 digests.

## Install

```bash
composer require pollora/oauth-server
```

Needs WordPress 6.5 or later, PHP 8.3 and the cURL extension.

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
Scope::currentAllows('my-plugin:run'); // the same for a scope the host declares

// Declared with the configuration, asked at each request:
new Configuration(..., scopes: fn (): array => ['my-plugin:run' => 'Run the jobs of this site.']);
```

### Names

`Names` holds the options, transients, cron hook, nonce action and filters. The defaults (`pollora_oauth_*`) suit a new site. A plugin that already ran its own server passes the names it has always used, so that the clients, tokens and schedule of an existing site carry over:

```php
new Configuration(..., names: new Names(clientsOption: 'my_plugin_oauth_clients', /* ... */));
```

The filters are `maxClientsFilter` (cap on self-registered clients, default 100), `rateLimitFilter` (`['limit' => 20, 'window' => 3600]`) and `clientHostFilter` (see below).

### Clients that identify themselves with a URL

A client may use the https URL of its [metadata document](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00) as its `client_id`. The server reads the document when a signed-in user is asked to approve the client, and shows on the consent screen the host that serves it. Once approved, the client is listed with the others and removed the same way.

This follows `registrationOpen` by default. To set it apart, for instance to close registration, which the specification deprecates, and keep metadata documents:

```php
new Configuration(..., registrationOpen: fn () => false, clientDocumentsOpen: fn () => true);
```

`clientHostFilter` decides which hosts are accepted. To allow a list:

```php
add_filter('pollora_oauth_client_host_allowed', fn (bool $allowed, string $host): bool => in_array($host, ['claude.ai'], true), 10, 2);
```

Closing the option or refusing a host stops new approvals. A client already approved keeps its access until an administrator removes it.

Only public clients are supported (`token_endpoint_auth_method: none`). The document is at most 5 KB, served as JSON with status 200 and no redirect, from a public domain name that has an IPv4 address.

A site that reaches the internet through an HTTP proxy (`WP_PROXY_HOST`) cannot use them: the proxy resolves names itself, so the server cannot check where the request goes. List the hosts concerned in `WP_PROXY_BYPASS_HOSTS`, or rely on dynamic registration.

### Administering clients

```php
$server->clients()->create('My app', ['https://app.example/cb']);
$server->clients()->all();
$server->tokens()->liveAccessTokenSummaries();
```

## Security

See [SECURITY.md](SECURITY.md). The invariants that matter (PKCE S256 only, nothing stored in the clear) are checked in CI.

### Behind a proxy

Limits count by `REMOTE_ADDR`, the only address a client cannot choose. Behind a proxy or a CDN, restore the visitor's address in the web server or in `wp-config.php`, as WordPress hosts usually do, or every visitor shares one registration limit.

## License

MIT.

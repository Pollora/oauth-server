<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

use Closure;

/**
 * What the host of the server decides: where the endpoints live, what the tokens give access to,
 * who may approve a request and whether clients may register themselves.
 *
 * The capability and the two opening rules are closures because they follow a setting an administrator can change at any time:
 * they are asked at each request, never once at boot.
 */
final readonly class Configuration
{
    /** @var list<string> */
    public array $tokenRoutes;

    /** @var Closure():bool */
    public Closure $clientDocumentsOpen;

    /** @var (Closure():array<array-key, mixed>)|null */
    private ?Closure $scopes;

    /**
     * @param  non-falsy-string  $restNamespace  REST namespace of the token, revoke and register endpoints, such as `my-plugin/v1`.
     * @param  Closure():string  $resourceUrl  URL of the protected resource, announced in the discovery document.
     * @param  string  $resourceRoute  REST namespace of the protected resource: a refusal there tells the client where to authenticate.
     * @param  list<string>  $tokenRoutes  REST namespaces a token alone may reach; every other route refuses it, whoever the token belongs to.
     * @param  Closure():string  $capability  Capability the user who approves a request, and the user a token is exchanged for, must hold.
     * @param  Closure():bool  $registrationOpen  Whether a client may register itself.
     * @param  Names  $names  Names of the options, transients, hook and filters.
     * @param  (Closure():bool)|null  $clientDocumentsOpen  Whether a client may identify itself with the URL of its metadata document. Follows
     *                                                      `$registrationOpen` by default: a site that wants an administrator to create each client wants it here too.
     * @param  (Closure():array<array-key, mixed>)|null  $scopes  Scopes on top of `read` and `write`, each a name such as `my-plugin:run`
     *                                                            and the sentence the consent screen shows for it.
     */
    public function __construct(
        public string $restNamespace,
        public Closure $resourceUrl,
        public string $resourceRoute,
        array $tokenRoutes,
        public Closure $capability,
        public Closure $registrationOpen,
        public Names $names = new Names,
        ?Closure $clientDocumentsOpen = null,
        ?Closure $scopes = null,
    ) {
        if ($restNamespace === '' || $restNamespace !== trim($restNamespace, '/') || $resourceRoute === '') {
            throw new InvalidConfigurationException('The REST namespace and the resource route must be set, without a slash at either end.');
        }

        $this->tokenRoutes = array_values($tokenRoutes);
        $this->clientDocumentsOpen = $clientDocumentsOpen ?? $registrationOpen;
        $this->scopes = $scopes;
    }

    /**
     * The scopes the host declares, asked at each request. A name is `owner:right`, so
     * that none can pass for `read` or `write`, and each needs its sentence: a user
     * does not agree to what is not said.
     *
     * @return array<string, string>
     */
    public function extraScopes(): array
    {
        $declared = [];

        foreach ($this->scopes instanceof Closure ? ($this->scopes)() : [] as $name => $description) {
            if (is_string($name) && preg_match('/^[a-z0-9_-]+:[a-z0-9_-]+\z/', $name) === 1 && is_string($description) && trim($description) !== '') {
                $declared[$name] = $description;
            }
        }

        return $declared;
    }
}

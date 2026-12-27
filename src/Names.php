<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

/**
 * The names under which the server stores and announces things on a site: options, transients,
 * the cron hook, the nonce action, the filters.
 *
 * The defaults suit a site that gets the server for the first time. A plugin that already ran its own
 * server passes the names it has always used, so that the clients, tokens and schedule of an
 * existing site carry over unchanged: renaming an option would sign every client out.
 */
final readonly class Names
{
    /**
     * @param  non-empty-string  $clientsOption  Option holding the registered clients.
     * @param  non-empty-string  $accessTokensOption  Option holding the hashed access tokens.
     * @param  non-empty-string  $refreshTokensOption  Option holding the hashed refresh tokens.
     * @param  non-empty-string  $codePrefix  Prefix of the transients holding the authorisation codes.
     * @param  non-empty-string  $registrationPrefix  Prefix of the transients counting registrations by address.
     * @param  non-empty-string  $lockPrefix  Prefix of the option rows used as locks.
     * @param  non-empty-string  $cronHook  Hook of the daily clean-up of expired grants.
     * @param  non-empty-string  $nonceAction  Action of the consent screen's nonce.
     * @param  non-empty-string  $maxClientsFilter  Filter on the number of self-registered clients.
     * @param  non-empty-string  $rateLimitFilter  Filter on the registration rate limit.
     * @param  non-empty-string  $documentPrefix  Prefix of the transients holding the client metadata documents.
     * @param  non-empty-string  $clientHostFilter  Filter on whether clients described by a document on a given host are accepted.
     */
    public function __construct(
        public string $clientsOption = 'pollora_oauth_clients',
        public string $accessTokensOption = 'pollora_oauth_access_tokens',
        public string $refreshTokensOption = 'pollora_oauth_refresh_tokens',
        public string $codePrefix = 'pollora_oauth_code_',
        public string $registrationPrefix = 'pollora_oauth_reg_rate_',
        public string $lockPrefix = 'pollora_oauth_lock_',
        public string $cronHook = 'pollora_oauth_purge_expired_grants',
        public string $nonceAction = 'pollora_oauth_authorize',
        public string $maxClientsFilter = 'pollora_oauth_max_registered_clients',
        public string $rateLimitFilter = 'pollora_oauth_registration_rate_limit',
        public string $documentPrefix = 'pollora_oauth_client_doc_',
        public string $clientHostFilter = 'pollora_oauth_client_host_allowed',
    ) {
        foreach (get_object_vars($this) as $name => $value) {
            if ($value === '') {
                throw new InvalidConfigurationException(sprintf('The name "%s" cannot be empty.', $name));
            }
        }
    }
}

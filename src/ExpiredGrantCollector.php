<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

/**
 * Removes expired tokens, and tokens belonging to deleted users.
 *
 * Tokens live in options rather than transients, which buys reliability across
 * object-cache flushes but costs automatic expiry. Without this, an option that
 * is read on every authenticated request would grow by two records an hour, for
 * ever — a slow leak that only becomes visible as an unexplained slowdown some
 * months later.
 *
 * Expired records are already treated as absent when read, so this is
 * housekeeping rather than enforcement. Deleting a user is different: that has
 * to revoke immediately, because the tokens themselves are still within their
 * validity window.
 */
final class ExpiredGrantCollector
{
    public function __construct(
        private readonly Names $names,
        private readonly TokenRepository $tokens,
        private readonly ClientRepository $clients,
    ) {}

    /**
     * Attach the scheduling and cleanup hooks.
     */
    public function register(): void
    {
        add_action('init', $this->scheduleSweep(...));
        add_action($this->names->cronHook, $this->sweep(...));

        // Both hooks: `delete_user` fires on single sites, `wpmu_delete_user`
        // on multisite, and neither fires in place of the other.
        add_action('delete_user', $this->revokeForUser(...));
        add_action('wpmu_delete_user', $this->revokeForUser(...));
    }

    /**
     * Ensure the daily sweep is scheduled.
     */
    public function scheduleSweep(): void
    {
        if (wp_next_scheduled($this->names->cronHook)) {
            return;
        }

        wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', $this->names->cronHook);
    }

    /**
     * Remove every expired token record, then the self-registered clients that
     * never connected within a week. A client that has connected once is kept,
     * whatever became of its tokens.
     */
    public function sweep(): void
    {
        $this->tokens->purgeExpired();
        $this->clients->purgeStale();
    }

    /**
     * Revoke every token belonging to a user being deleted.
     *
     * @param  int  $userId  Identifier of the user being deleted.
     */
    public function revokeForUser(int $userId): void
    {
        $this->tokens->revokeUser($userId);
    }
}

<?php

declare(strict_types=1);

use Pollora\OAuthServer\TokenRepository;

const ACCESS = 'pollora_oauth_access_tokens';
const REFRESH = 'pollora_oauth_refresh_tokens';

beforeEach(function (): void {
    $this->store = function (string $option, string $token, mixed $record): void {
        $this->optionValues[$option][hash('sha256', $token)] = $record;
    };
});

describe('reading a stored access token', function (): void {
    it('gives typed values from what the option holds, whatever type it was saved with', function (): void {
        $expires = time() + 600;
        ($this->store)(ACCESS, 'tok', [
            'user_id' => '7',
            'client_id' => 'c1',
            'scopes' => ['read', 5],
            'expires_at' => (string) $expires,
            'family' => 'fam',
        ]);

        expect((new TokenRepository)->findAccessToken('tok'))->toBe([
            'user_id' => 7,
            'client_id' => 'c1',
            'scopes' => ['read', '5'],
            'expires_at' => $expires,
            'family' => 'fam',
        ]);
    });

    it('fills what a sparse record lacks with empty values', function (): void {
        ($this->store)(ACCESS, 'tok', ['expires_at' => time() + 600]);

        $record = (new TokenRepository)->findAccessToken('tok');

        expect($record['user_id'])->toBe(0)
            ->and($record['client_id'])->toBe('')
            ->and($record['scopes'])->toBe([])
            ->and($record['family'])->toBeNull();
    });

    it('reads a scope that is a bare string as the one scope it names', function (): void {
        ($this->store)(ACCESS, 'tok', ['expires_at' => time() + 600, 'scopes' => 'read']);

        expect((new TokenRepository)->findAccessToken('tok')['scopes'])->toBe(['read']);
    });

    it('takes a family that is empty or not a string for no family', function (mixed $family): void {
        ($this->store)(ACCESS, 'tok', ['expires_at' => time() + 600, 'family' => $family]);

        expect((new TokenRepository)->findAccessToken('tok')['family'])->toBeNull();
    })->with(['empty' => [''], 'a number' => [5], 'a list' => [['x']]]);

    it('treats an expired, undated, spent or malformed record as no token', function (mixed $record): void {
        ($this->store)(ACCESS, 'tok', $record);

        expect((new TokenRepository)->findAccessToken('tok'))->toBeNull();
    })->with([
        'expired' => [['expires_at' => time() - 1, 'user_id' => 1]],
        'without an expiry' => [['user_id' => 1]],
        'an expiry of zero' => [['user_id' => 1, 'expires_at' => 0]],
        'spent' => [['user_id' => 1, 'expires_at' => time() + 600, 'spent' => true]],
        'not an array' => ['broken'],
    ]);

    it('is not fooled by a spent flag that is only truthy', function (): void {
        ($this->store)(ACCESS, 'tok', ['user_id' => 1, 'expires_at' => time() + 600, 'spent' => 1]);

        expect((new TokenRepository)->findAccessToken('tok'))->not->toBeNull();
    });
});

describe('the clients that hold a live token', function (): void {
    it('lists the clients of live access and refresh tokens, once each', function (): void {
        $live = time() + 600;
        ($this->store)(ACCESS, 'a1', ['client_id' => 'one', 'expires_at' => $live]);
        ($this->store)(ACCESS, 'a2', ['client_id' => 'one', 'expires_at' => $live]);
        ($this->store)(REFRESH, 'r1', ['client_id' => 'two', 'expires_at' => (string) $live]);

        expect((new TokenRepository)->clientsWithLiveTokens())->toBe(['one' => true, 'two' => true]);
    });

    it('leaves out the expired, the spent markers, the undated and what is not a record', function (): void {
        ($this->store)(ACCESS, 'old', ['client_id' => 'expired', 'expires_at' => time() - 5]);
        ($this->store)(REFRESH, 'marker', ['client_id' => 'spent', 'expires_at' => time() + 600, 'spent' => true]);
        ($this->store)(ACCESS, 'undated', ['client_id' => 'undated']);
        ($this->store)(ACCESS, 'junk', 'junk');

        expect((new TokenRepository)->clientsWithLiveTokens())->toBe([]);
    });

    it('files a live token without a client under the empty identifier', function (): void {
        ($this->store)(ACCESS, 'orphan', ['expires_at' => time() + 600]);

        expect((new TokenRepository)->clientsWithLiveTokens())->toBe(['' => true]);
    });
});

describe('the summary of live access tokens', function (): void {
    it('counts, dates and attributes the tokens of each client', function (): void {
        $now = time();
        ($this->store)(ACCESS, 'a', ['client_id' => 'c1', 'user_id' => '3', 'created_at' => $now - 50, 'expires_at' => $now + 100]);
        ($this->store)(ACCESS, 'b', ['client_id' => 'c1', 'user_id' => 4, 'created_at' => (string) ($now - 10), 'expires_at' => (string) ($now + 500)]);
        ($this->store)(ACCESS, 'c', ['client_id' => 'c1', 'user_id' => 3, 'created_at' => $now - 90, 'expires_at' => $now + 200]);
        ($this->store)(ACCESS, 'd', ['client_id' => 'c2', 'user_id' => 0, 'expires_at' => $now + 300]);

        expect((new TokenRepository)->liveAccessTokenSummaries())->toBe([
            'c1' => ['count' => 3, 'users' => [3, 4], 'issued' => $now - 10, 'expires' => $now + 500],
            'c2' => ['count' => 1, 'users' => [], 'issued' => 0, 'expires' => $now + 300],
        ]);
    });

    it('leaves out the expired, the undated and what is not a record', function (): void {
        ($this->store)(ACCESS, 'old', ['client_id' => 'c1', 'expires_at' => time() - 5]);
        ($this->store)(ACCESS, 'undated', ['client_id' => 'c1']);
        ($this->store)(ACCESS, 'junk', 7);

        expect((new TokenRepository)->liveAccessTokenSummaries())->toBe([]);
    });
});

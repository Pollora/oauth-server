<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

use RuntimeException;

/**
 * Thrown when a client metadata document cannot be fetched, or must not be trusted.
 */
final class InvalidClientDocumentException extends RuntimeException {}

<?php

declare(strict_types=1);

namespace Pollora\OAuthServer;

use InvalidArgumentException;

/**
 * The host of the server passed a configuration it cannot run with.
 */
final class InvalidConfigurationException extends InvalidArgumentException {}

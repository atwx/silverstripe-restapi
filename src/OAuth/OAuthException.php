<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

/**
 * An OAuth error (RFC 6749 5.2 / 4.1.2.1). With a redirect URI the client is
 * told by redirect; without one the member sees the message.
 */
class OAuthException extends \RuntimeException
{
    public function __construct(
        public readonly string $error,
        string $description,
        public readonly ?string $redirectUri = null,
        public readonly ?string $state = null,
        public readonly int $status = 400,
    ) {
        parent::__construct($description);
    }
}

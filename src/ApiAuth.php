<?php

declare(strict_types=1);

namespace Atwx\RestApi;

use Atwx\RestApi\Model\ApiToken;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Extensible;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Security\Security;

/**
 * Authenticates API and MCP requests by bearer token.
 *
 * A request is authenticated when its token is valid (ApiToken::fromRequest)
 * and fits the request context; extensions add context checks via
 * updateFitsContext (tenancy: the token's tenant is the current tenant).
 */
class ApiAuth
{
    use Configurable;
    use Extensible;
    use Injectable;

    public const OK = 200;

    public const UNAUTHENTICATED = 401;

    public const WRONG_CONTEXT = 403;

    private ?ApiToken $token = null;

    /**
     * Checks the request and, on success, logs in the token's member for this
     * request and records the use.
     *
     * @return int self::OK, self::UNAUTHENTICATED or self::WRONG_CONTEXT
     */
    public function authenticate(HTTPRequest $request): int
    {
        $this->token = null;
        $token = ApiToken::fromRequest($request);
        if (!$token) {
            return self::UNAUTHENTICATED;
        }
        $fits = true;
        $this->extend('updateFitsContext', $token, $request, $fits);
        if (!$fits) {
            return self::WRONG_CONTEXT;
        }
        $this->token = $token;
        Security::setCurrentUser($token->Member());
        $token->markUsed();
        return self::OK;
    }

    public function token(): ?ApiToken
    {
        return $this->token;
    }
}

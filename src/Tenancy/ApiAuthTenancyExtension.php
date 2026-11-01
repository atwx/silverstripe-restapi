<?php

declare(strict_types=1);

namespace Atwx\RestApi\Tenancy;

use Atwx\RestApi\Model\ApiToken;
use Atwx\Tenancy\TenantResolver;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Extension;

/**
 * A token works only in its own tenant: the current tenant must be the
 * token's, never one picked by host or session.
 *
 * @property \Atwx\RestApi\ApiAuth $owner
 */
class ApiAuthTenancyExtension extends Extension
{
    protected function updateFitsContext(ApiToken $token, HTTPRequest $request, bool &$fits): void
    {
        $fits = $fits && TenantResolver::singleton()->currentID() === (int) $token->TenantID;
    }
}

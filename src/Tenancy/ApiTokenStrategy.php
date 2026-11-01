<?php

declare(strict_types=1);

namespace Atwx\RestApi\Tenancy;

use Atwx\RestApi\Model\ApiToken;
use Atwx\Tenancy\Model\Tenant;
use Atwx\Tenancy\Resolver\ResolverStrategy;
use SilverStripe\Control\HTTPRequest;

/**
 * Resolves the tenant from a personal API token in the Authorization header.
 */
class ApiTokenStrategy implements ResolverStrategy
{
    public function resolve(?HTTPRequest $request): ?Tenant
    {
        $tenant = ApiToken::fromRequest($request)?->Tenant();
        return $tenant && $tenant->exists() && $tenant->Active ? $tenant : null;
    }
}

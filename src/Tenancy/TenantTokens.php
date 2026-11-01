<?php

declare(strict_types=1);

namespace Atwx\RestApi\Tenancy;

use Atwx\RestApi\Model\ApiToken;
use Atwx\Tenancy\Model\Tenant;
use SilverStripe\Security\Member;

/**
 * Issuing tokens bound to a tenant.
 */
class TenantTokens
{
    /**
     * @param array<string, mixed> $fields further fields, e.g. Scopes, ExpiresAt
     * @return array{ApiToken, string} the token and its plain value (show once)
     */
    public static function issue(Member $member, Tenant $tenant, string $label, array $fields = []): array
    {
        return ApiToken::issue($member, $label, ['TenantID' => $tenant->ID] + $fields);
    }
}

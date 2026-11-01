<?php

declare(strict_types=1);

namespace Atwx\RestApi\Tenancy;

use Atwx\Tenancy\Model\Tenant;
use SilverStripe\Core\Extension;

/**
 * Binds a token to one tenant: it is valid only while the tenant exists and
 * its member may access it.
 *
 * Tokens are not tenant-scoped on purpose: they are read before the tenant
 * is resolved (ApiTokenStrategy).
 *
 * @property \Atwx\RestApi\Model\ApiToken|TenantTokenExtension $owner
 * @property int $TenantID
 * @method Tenant Tenant()
 */
class TenantTokenExtension extends Extension
{
    private static array $has_one = [
        'Tenant' => Tenant::class,
    ];

    protected function updateIsValid(bool &$valid): void
    {
        $tenant = $this->owner->Tenant();
        $valid = $valid && $tenant->exists() && $tenant->canAccess($this->owner->Member());
    }

    protected function updateSummaryFields(array &$fields): void
    {
        $fields['Tenant.Title'] = _t(self::class . '.SUMMARY_TENANT', 'Tenant');
    }
}

<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

use Atwx\Tenancy\TenantResolver;
use SilverStripe\Core\Extension;
use SilverStripe\Security\Member;

/**
 * With tenancy, a program is connected to the tenant of the host it used:
 * only its members may agree, and the token is bound to that tenant.
 *
 * @property OAuthServer $owner
 */
class OAuthTenancyExtension extends Extension
{
    protected function updateCanAuthorize(Member $member, bool &$can): void
    {
        $tenant = TenantResolver::singleton()->current();
        $can = $can && $tenant !== null && $tenant->canAccess($member);
    }

    /**
     * @param array<string, mixed> $fields
     */
    protected function updateTokenFields(array &$fields): void
    {
        $fields['TenantID'] = TenantResolver::singleton()->currentID();
    }

    /**
     * @param array<string, mixed> $data
     */
    protected function updateConsentData(array &$data): void
    {
        $data['Context'] = (string) TenantResolver::singleton()->current()?->Title;
    }
}

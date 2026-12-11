<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * An authorization code (OAuth 2.1): one use, ten minutes, bound to the
 * client, its redirect URI and a PKCE challenge. Only a hash is stored.
 *
 * @property ?string $CodeHash
 * @property ?string $RedirectURI
 * @property ?string $CodeChallenge
 * @property ?string $Scope
 * @property ?string $Resource
 * @property ?string $TokenFields JSON of further ApiToken fields (e.g. TenantID)
 * @property ?string $ExpiresAt
 * @property int $ClientID
 * @property int $MemberID
 * @method OAuthClient Client()
 * @method Member Member()
 */
class OAuthCode extends DataObject
{
    private static string $table_name = 'RestApi_OAuthCode';

    private static array $db = [
        'CodeHash' => 'Varchar(64)',
        'RedirectURI' => 'Text',
        'CodeChallenge' => 'Varchar(128)',
        'Scope' => 'Varchar(255)',
        'Resource' => 'Varchar(255)',
        'TokenFields' => 'Text',
        'ExpiresAt' => 'Datetime',
    ];

    private static array $has_one = [
        'Client' => OAuthClient::class,
        'Member' => Member::class,
    ];

    private static array $indexes = [
        'CodeHash' => ['type' => 'unique', 'columns' => ['CodeHash']],
    ];

    public function isExpired(): bool
    {
        return strtotime((string) $this->ExpiresAt) <= DBDatetime::now()->getTimestamp();
    }

    /**
     * @return array<string, mixed>
     */
    public function tokenFields(): array
    {
        $fields = json_decode((string) $this->TokenFields, true);
        return is_array($fields) ? $fields : [];
    }

    public static function removeExpired(): void
    {
        static::get()->filter('ExpiresAt:LessThan', DBDatetime::now()->Rfc2822())->removeAll();
    }
}

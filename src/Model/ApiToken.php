<?php

declare(strict_types=1);

namespace Atwx\RestApi\Model;

use SilverStripe\Control\HTTPRequest;
use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * Personal access token of a member (REST API, MCP, scripts).
 *
 * Only a SHA-256 hash is stored; the plain token is shown once when issued.
 * Optional scopes (empty = everything the member may do) and expiry.
 * With atwx/silverstripe-tenancy the token is also bound to one tenant
 * (see TenantTokenExtension).
 *
 * @property ?string $Label
 * @property ?string $TokenHash
 * @property ?string $Scopes
 * @property ?string $ExpiresAt
 * @property ?string $LastUsedAt
 * @property int $MemberID
 * @property int $OAuthClientID
 * @method Member Member()
 * @method \Atwx\RestApi\OAuth\OAuthClient OAuthClient()
 */
class ApiToken extends DataObject
{
    private static string $table_name = 'RestApi_ApiToken';

    /**
     * Prefix of plain tokens; makes them recognisable (e.g. for secret scanners).
     */
    private static string $prefix = 'tok_';

    private static string $singular_name = 'API token';

    private static string $plural_name = 'API tokens';

    private static array $db = [
        'Label' => 'Varchar(255)',
        'TokenHash' => 'Varchar(64)',
        // Comma-separated; empty means no restriction beyond the member's rights.
        'Scopes' => 'Varchar(255)',
        'ExpiresAt' => 'Datetime',
        'LastUsedAt' => 'Datetime',
    ];

    private static array $has_one = [
        'Member' => Member::class,
        // Set for tokens a program obtained by OAuth (one per program and member).
        'OAuthClient' => \Atwx\RestApi\OAuth\OAuthClient::class,
    ];

    private static array $indexes = [
        'TokenHash' => ['type' => 'unique', 'columns' => ['TokenHash']],
    ];

    private static array $summary_fields = [
        'Label' => 'Label',
        'Member.Email' => 'Person',
        'LastUsedAt' => 'Last used',
    ];

    public function summaryFields()
    {
        $fields = [
            'Label' => _t(self::class . '.SUMMARY_LABEL', 'Label'),
            'Member.Email' => _t(self::class . '.SUMMARY_MEMBER', 'Person'),
            'LastUsedAt' => _t(self::class . '.SUMMARY_LAST_USED', 'Last used'),
        ];
        $this->extend('updateSummaryFields', $fields);
        return $fields;
    }

    /**
     * Creates a token and returns it together with the plain value.
     *
     * @param array<string, mixed> $fields further fields, e.g. Scopes, ExpiresAt, TenantID
     * @return array{static, string}
     */
    public static function issue(Member $member, string $label, array $fields = []): array
    {
        $plain = static::config()->get('prefix') . bin2hex(random_bytes(20));
        $token = static::create(array_merge($fields, [
            'Label' => $label,
            'TokenHash' => static::hash($plain),
            'MemberID' => $member->ID,
        ]));
        $token->write();
        return [$token, $plain];
    }

    /**
     * The valid token of a request ("Authorization: Bearer <token>"), or null.
     *
     * Valid means: known, not expired, member exists, and no extension objects
     * (e.g. the tenant is inactive or the member lost access to it).
     */
    public static function fromRequest(?HTTPRequest $request): ?static
    {
        $header = trim((string) $request?->getHeader('Authorization'));
        $prefix = preg_quote((string) static::config()->get('prefix'), '/');
        if (!preg_match('/^Bearer\s+(' . $prefix . '[0-9a-f]{40})$/', $header, $match)) {
            return null;
        }
        $token = static::get()->filter('TokenHash', static::hash($match[1]))->first();
        return $token && $token->isValid() ? $token : null;
    }

    public function isValid(): bool
    {
        $valid = $this->Member()->exists() && !$this->isExpired();
        $this->extend('updateIsValid', $valid);
        return $valid;
    }

    public function isExpired(): bool
    {
        return $this->ExpiresAt !== null && $this->ExpiresAt !== ''
            && strtotime((string) $this->ExpiresAt) <= DBDatetime::now()->getTimestamp();
    }

    /**
     * @return string[]
     */
    public function scopeList(): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string) $this->Scopes))));
    }

    /**
     * Whether the token allows a scope; a token without scopes allows everything.
     */
    public function hasScope(string $scope): bool
    {
        $scopes = $this->scopeList();
        return $scopes === [] || in_array($scope, $scopes, true);
    }

    public function markUsed(): void
    {
        $this->LastUsedAt = DBDatetime::now()->Rfc2822();
        $this->write();
    }

    protected static function hash(string $plain): string
    {
        return hash('sha256', $plain);
    }
}

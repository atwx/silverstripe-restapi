<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\FieldType\DBDatetime;

/**
 * A program registered by OAuth dynamic client registration (RFC 7591), e.g.
 * an MCP client such as Mistral, claude.ai or an IDE. Anyone may register one;
 * it gets access only when a member agrees on the consent page.
 *
 * @property ?string $ClientID
 * @property ?string $SecretHash
 * @property ?string $Name
 * @property ?string $RedirectURIs JSON list
 * @property ?string $AuthMethod none, client_secret_post or client_secret_basic
 */
class OAuthClient extends DataObject
{
    private static string $table_name = 'RestApi_OAuthClient';

    private static array $db = [
        'ClientID' => 'Varchar(64)',
        'SecretHash' => 'Varchar(64)',
        'Name' => 'Varchar(100)',
        'RedirectURIs' => 'Text',
        'AuthMethod' => 'Varchar(32)',
    ];

    private static array $indexes = [
        'ClientID' => ['type' => 'unique', 'columns' => ['ClientID']],
    ];

    public static function byClientID(string $clientID): ?static
    {
        return $clientID === '' ? null : static::get()->filter('ClientID', $clientID)->first();
    }

    /**
     * @return list<string>
     */
    public function redirectUris(): array
    {
        $uris = json_decode((string) $this->RedirectURIs, true);
        return is_array($uris) ? array_values(array_filter($uris, 'is_string')) : [];
    }

    public function isPublic(): bool
    {
        return $this->AuthMethod === 'none';
    }

    /**
     * The registered redirect URI a request names; loopback URIs match on any
     * port, as native apps pick a free one (RFC 8252 7.3).
     */
    public function matchRedirectUri(?string $uri): ?string
    {
        $registered = $this->redirectUris();
        if ($uri === null || $uri === '') {
            return count($registered) === 1 ? $registered[0] : null;
        }
        foreach ($registered as $candidate) {
            if ($candidate === $uri || (self::isLoopback($candidate) && self::withoutPort($candidate) === self::withoutPort($uri))) {
                return $uri;
            }
        }
        return null;
    }

    public function checkSecret(string $secret): bool
    {
        return $this->SecretHash !== null && $this->SecretHash !== '' && hash_equals((string) $this->SecretHash, hash('sha256', $secret));
    }

    /**
     * Host of the first redirect URI, shown on the consent page next to the
     * name the client gave itself (which anyone can choose).
     */
    public function redirectHost(): string
    {
        $uri = $this->redirectUris()[0] ?? '';
        $host = parse_url($uri, PHP_URL_HOST);
        return is_string($host) && $host !== '' ? $host : (string) parse_url($uri, PHP_URL_SCHEME);
    }

    public static function isLoopback(string $uri): bool
    {
        return parse_url($uri, PHP_URL_SCHEME) === 'http'
            && in_array(parse_url($uri, PHP_URL_HOST), ['127.0.0.1', 'localhost', '[::1]'], true);
    }

    private static function withoutPort(string $uri): string
    {
        return (string) preg_replace('#^(http://[^/:]+|http://\[::1\]):\d+#', '$1', $uri);
    }

    /**
     * Registrations that were never used are removed after a while.
     */
    public static function removeUnused(int $days = 7): void
    {
        $before = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - $days * 86400);
        foreach (static::get()->filter('Created:LessThan', $before) as $client) {
            if (!OAuthCode::get()->filter('ClientID', $client->ID)->exists()
                && !\Atwx\RestApi\Model\ApiToken::get()->filter('OAuthClientID', $client->ID)->exists()) {
                $client->delete();
            }
        }
    }
}

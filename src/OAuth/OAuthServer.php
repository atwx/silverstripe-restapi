<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

use Atwx\RestApi\Model\ApiToken;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Extensible;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * OAuth 2.1 authorization server for MCP clients (MCP authorization spec
 * 2025-06-18): dynamic client registration, authorization code with PKCE
 * (S256 only), no refresh tokens. The access token is an ordinary ApiToken
 * (no expiry, labelled with the program's name), so it is checked, listed
 * and revoked like a personal token; a new authorization of the same program
 * by the same member replaces the earlier token.
 *
 * Off by default:
 *
 * ```yaml
 * Atwx\RestApi\OAuth\OAuthServer:
 *   enabled: true
 * ```
 *
 * Extension hooks: updateCanAuthorize(Member, &$can), updateTokenFields(&$fields)
 * (e.g. the current tenant), updateConsentData(&$data), updateOrigin(HTTPRequest, &$origin).
 */
class OAuthServer
{
    use Configurable;
    use Extensible;
    use Injectable;

    private static bool $enabled = false;

    /** Path of the protected MCP endpoint (resource), without slashes. */
    private static string $resource_path = 'mcp';

    /** Name of the app on the consent page; empty: the server name of the MCP controller. */
    private static string $app_name = '';

    private static int $code_lifetime = 600;

    /**
     * Path of the OAuth endpoints (register, authorize, token). Not "oauth",
     * where bigfork/silverstripe-oauth has its sign-in callback. Clients find
     * the endpoints in the metadata; change it together with the route.
     */
    private static string $endpoint_path = 'mcp-oauth';

    public function endpoint(string $action, ?HTTPRequest $request = null): string
    {
        return ($request ? $this->origin($request) : '') . '/' . trim((string) static::config()->get('endpoint_path'), '/') . '/' . $action;
    }

    public function enabled(): bool
    {
        return (bool) static::config()->get('enabled');
    }

    /**
     * Scheme and host the client used, e.g. https://acme.example.org; the
     * issuer and base of all endpoints.
     */
    public function origin(?HTTPRequest $request): string
    {
        $host = (string) ($request?->getHeader('Host') ?: parse_url(Director::absoluteBaseURL(), PHP_URL_HOST));
        $origin = (Director::is_https($request) ? 'https://' : 'http://') . preg_replace('/[^a-zA-Z0-9.:\-\[\]]/', '', $host);
        $this->extend('updateOrigin', $request, $origin);
        return $origin;
    }

    public function resource(?HTTPRequest $request): string
    {
        return $this->origin($request) . '/' . trim((string) static::config()->get('resource_path'), '/');
    }

    public function resourceMetadataUrl(?HTTPRequest $request): string
    {
        return $this->origin($request) . '/.well-known/oauth-protected-resource/' . trim((string) static::config()->get('resource_path'), '/');
    }

    /**
     * @return array<string, mixed> RFC 9728 protected resource metadata
     */
    public function resourceMetadata(?HTTPRequest $request): array
    {
        return [
            'resource' => $this->resource($request),
            'authorization_servers' => [$this->origin($request)],
            'bearer_methods_supported' => ['header'],
            'resource_name' => $this->appName(),
        ];
    }

    /**
     * @return array<string, mixed> RFC 8414 authorization server metadata
     */
    public function serverMetadata(?HTTPRequest $request): array
    {
        $origin = $this->origin($request);
        return [
            'issuer' => $origin,
            'authorization_endpoint' => $this->endpoint('authorize', $request),
            'token_endpoint' => $this->endpoint('token', $request),
            'registration_endpoint' => $this->endpoint('register', $request),
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['none', 'client_secret_post', 'client_secret_basic'],
            'authorization_response_iss_parameter_supported' => true,
        ];
    }

    /**
     * Dynamic client registration (RFC 7591).
     *
     * @param array<string, mixed> $metadata
     * @return array<string, mixed> the client information response
     * @throws OAuthException invalid_redirect_uri or invalid_client_metadata
     */
    public function register(array $metadata): array
    {
        $uris = $metadata['redirect_uris'] ?? null;
        if (!is_array($uris) || $uris === [] || count($uris) > 10) {
            throw new OAuthException('invalid_redirect_uri', 'redirect_uris must list one to ten URIs.');
        }
        foreach ($uris as $uri) {
            if (!is_string($uri) || !self::acceptableRedirectUri($uri)) {
                throw new OAuthException('invalid_redirect_uri', 'Redirect URIs must use https, a loopback address over http, or a private scheme (RFC 8252).');
            }
        }
        $method = (string) ($metadata['token_endpoint_auth_method'] ?? 'client_secret_basic');
        if (!in_array($method, ['none', 'client_secret_post', 'client_secret_basic'], true)) {
            throw new OAuthException('invalid_client_metadata', 'Unsupported token_endpoint_auth_method.');
        }
        $grants = $metadata['grant_types'] ?? ['authorization_code'];
        if (!is_array($grants) || !in_array('authorization_code', $grants, true)) {
            throw new OAuthException('invalid_client_metadata', 'Only the authorization_code grant is supported.');
        }
        $name = trim(is_string($metadata['client_name'] ?? null) ? $metadata['client_name'] : '');
        OAuthClient::removeUnused();

        $client = OAuthClient::create([
            'ClientID' => bin2hex(random_bytes(16)),
            'Name' => mb_substr($name !== '' ? $name : 'MCP client', 0, 100),
            'RedirectURIs' => json_encode(array_values($uris), JSON_UNESCAPED_SLASHES),
            'AuthMethod' => $method,
        ]);
        $secret = null;
        if ($method !== 'none') {
            $secret = bin2hex(random_bytes(24));
            $client->SecretHash = hash('sha256', $secret);
        }
        $client->write();
        return array_filter([
            'client_id' => $client->ClientID,
            'client_secret' => $secret,
            'client_id_issued_at' => DBDatetime::now()->getTimestamp(),
            'client_secret_expires_at' => $secret !== null ? 0 : null,
            'client_name' => $client->Name,
            'redirect_uris' => $client->redirectUris(),
            'token_endpoint_auth_method' => $method,
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
        ], static fn (mixed $v): bool => $v !== null);
    }

    public static function acceptableRedirectUri(string $uri): bool
    {
        $scheme = strtolower((string) parse_url($uri, PHP_URL_SCHEME));
        if (str_contains($uri, '#') || $scheme === '') {
            return false;
        }
        if ($scheme === 'https') {
            return (string) parse_url($uri, PHP_URL_HOST) !== '';
        }
        if ($scheme === 'http') {
            return OAuthClient::isLoopback($uri);
        }
        // Private-use schemes of native apps are reverse domain names (com.example.app:/cb).
        return str_contains($scheme, '.') && !in_array($scheme, ['javascript', 'data', 'file'], true);
    }

    /**
     * Checks an authorization request (before login and consent).
     *
     * @param array<string, mixed> $params query parameters
     * @return array{client: OAuthClient, redirect_uri: string, state: ?string, challenge: string, scope: string, resource: string}
     * @throws OAuthException with a redirect URI when the client may be told, without one otherwise
     */
    public function validateAuthorization(array $params, ?HTTPRequest $request): array
    {
        $client = OAuthClient::byClientID((string) ($params['client_id'] ?? ''));
        if (!$client) {
            throw new OAuthException('invalid_client', 'Unknown program (client_id).');
        }
        $redirect = $client->matchRedirectUri(isset($params['redirect_uri']) ? (string) $params['redirect_uri'] : null);
        if ($redirect === null) {
            throw new OAuthException('invalid_request', 'The redirect URI was not registered for this program.');
        }
        $state = isset($params['state']) ? (string) $params['state'] : null;
        if (($params['response_type'] ?? '') !== 'code') {
            throw new OAuthException('unsupported_response_type', 'Only response_type=code is supported.', $redirect, $state);
        }
        $challenge = (string) ($params['code_challenge'] ?? '');
        if (!preg_match('/^[A-Za-z0-9_-]{43,128}$/', $challenge) || ($params['code_challenge_method'] ?? '') !== 'S256') {
            throw new OAuthException('invalid_request', 'PKCE with code_challenge_method=S256 is required.', $redirect, $state);
        }
        $resource = (string) ($params['resource'] ?? '');
        $origin = $this->origin($request);
        if ($resource !== '' && $resource !== $origin && !str_starts_with($resource, $origin . '/')) {
            throw new OAuthException('invalid_target', 'The resource is not served here.', $redirect, $state);
        }
        return [
            'client' => $client,
            'redirect_uri' => $redirect,
            'state' => $state,
            'challenge' => $challenge,
            'scope' => mb_substr((string) ($params['scope'] ?? ''), 0, 255),
            'resource' => $resource !== '' ? $resource : $this->resource($request),
        ];
    }

    public function canAuthorize(Member $member): bool
    {
        $can = true;
        $this->extend('updateCanAuthorize', $member, $can);
        return $can;
    }

    /**
     * Issues the code after the member agreed.
     *
     * @param array{client: OAuthClient, redirect_uri: string, state: ?string, challenge: string, scope: string, resource: string} $authorization
     * @return string the plain code
     */
    public function issueCode(array $authorization, Member $member): string
    {
        OAuthCode::removeExpired();
        $fields = [];
        $this->extend('updateTokenFields', $fields);
        $code = bin2hex(random_bytes(24));
        OAuthCode::create([
            'CodeHash' => hash('sha256', $code),
            'ClientID' => $authorization['client']->ID,
            'MemberID' => $member->ID,
            'RedirectURI' => $authorization['redirect_uri'],
            'CodeChallenge' => $authorization['challenge'],
            'Scope' => $authorization['scope'],
            'Resource' => $authorization['resource'],
            'TokenFields' => json_encode($fields),
            'ExpiresAt' => date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() + (int) static::config()->get('code_lifetime')),
        ])->write();
        return $code;
    }

    /**
     * Where the member is sent after deciding (code or error, state, iss).
     *
     * @param array<string, string|null> $params
     */
    public function redirectTo(string $redirectUri, array $params, ?HTTPRequest $request): string
    {
        $params['iss'] = $this->origin($request);
        $query = http_build_query(array_filter($params, static fn (?string $v): bool => $v !== null));
        return $redirectUri . (str_contains($redirectUri, '?') ? '&' : '?') . $query;
    }

    /**
     * Token request (grant_type=authorization_code).
     *
     * @param array<string, mixed> $params form parameters
     * @return array<string, mixed> the token response
     * @throws OAuthException
     */
    public function exchange(array $params, ?string $basicUser = null, ?string $basicPassword = null): array
    {
        if (($params['grant_type'] ?? '') !== 'authorization_code') {
            throw new OAuthException('unsupported_grant_type', 'Only grant_type=authorization_code is supported.');
        }
        $client = OAuthClient::byClientID((string) ($basicUser ?? $params['client_id'] ?? ''));
        if (!$client) {
            throw new OAuthException('invalid_client', 'Unknown client.', status: 401);
        }
        if (!$client->isPublic() && !$client->checkSecret((string) ($basicPassword ?? $params['client_secret'] ?? ''))) {
            throw new OAuthException('invalid_client', 'Client authentication failed.', status: 401);
        }
        $code = OAuthCode::get()->filter('CodeHash', hash('sha256', (string) ($params['code'] ?? '')))->first();
        if (!$code instanceof OAuthCode) {
            throw new OAuthException('invalid_grant', 'Unknown or used code.');
        }
        // One use only, whatever happens next.
        $code->delete();
        if ($code->isExpired() || (int) $code->ClientID !== (int) $client->ID) {
            throw new OAuthException('invalid_grant', 'The code has expired or belongs to another client.');
        }
        if (isset($params['redirect_uri']) && (string) $params['redirect_uri'] !== (string) $code->RedirectURI) {
            throw new OAuthException('invalid_grant', 'redirect_uri does not match the authorization request.');
        }
        $verifier = (string) ($params['code_verifier'] ?? '');
        $expected = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        if (!preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $verifier) || !hash_equals((string) $code->CodeChallenge, $expected)) {
            throw new OAuthException('invalid_grant', 'PKCE verification failed.');
        }
        $member = $code->Member();
        if (!$member->exists() || !$this->canAuthorize($member)) {
            throw new OAuthException('invalid_grant', 'The member may no longer authorize programs.');
        }
        $fields = $code->tokenFields() + ['OAuthClientID' => $client->ID];
        // The same program connected again by the same member (in the same context) replaces its earlier access.
        foreach (ApiToken::get()->filter(['OAuthClientID' => $client->ID, 'MemberID' => $member->ID] + $code->tokenFields()) as $old) {
            $old->delete();
        }
        [, $plain] = ApiToken::issue($member, (string) $client->Name, $fields);
        return array_filter([
            'access_token' => $plain,
            'token_type' => 'Bearer',
            'scope' => $code->Scope !== '' ? $code->Scope : null,
        ], static fn (mixed $v): bool => $v !== null);
    }

    /**
     * @return array<string, mixed> what the consent page shows
     */
    public function consentData(OAuthClient $client, Member $member): array
    {
        $data = [
            'AppName' => $this->appName(),
            'ClientName' => $client->Name,
            'ClientHost' => $client->redirectHost(),
            'MemberName' => trim((string) $member->getName()) ?: (string) $member->Email,
            'MemberEmail' => (string) $member->Email,
            'Context' => '',
        ];
        $this->extend('updateConsentData', $data);
        return $data;
    }

    public function appName(): string
    {
        $name = (string) static::config()->get('app_name');
        return $name !== '' ? $name : (string) \Atwx\RestApi\Mcp\McpController::config()->get('server_name');
    }
}

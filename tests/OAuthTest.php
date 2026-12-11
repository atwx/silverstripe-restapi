<?php

declare(strict_types=1);

namespace Atwx\RestApi\Tests;

use Atwx\RestApi\ApiAuth;
use Atwx\RestApi\Model\ApiToken;
use Atwx\RestApi\OAuth\OAuthClient;
use Atwx\RestApi\OAuth\OAuthController;
use Atwx\RestApi\OAuth\OAuthException;
use Atwx\RestApi\OAuth\OAuthServer;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Config;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

class OAuthTest extends SapphireTest
{
    protected $usesDatabase = true;

    private const VERIFIER = 'a-verifier-that-is-long-enough-for-pkce-0123456789';

    private Member $member;

    protected function setUp(): void
    {
        parent::setUp();
        Config::modify()->set(OAuthServer::class, 'enabled', true);
        $this->member = Member::create(['Email' => 'oauth@example.org', 'FirstName' => 'Olga']);
        $this->member->write();
        if (class_exists(\Atwx\Tenancy\Model\Tenant::class)) {
            // With tenancy the member must belong to the tenant of the request.
            $tenant = \Atwx\Tenancy\Model\Tenant::create(['Title' => 'OAuth', 'Slug' => 'oauth-test']);
            $tenant->write();
            \Atwx\Tenancy\Model\TenantMembership::create([
                'TenantID' => $tenant->ID,
                'MemberID' => $this->member->ID,
                'Role' => \Atwx\Tenancy\Model\TenantMembership::config()->get('default_role'),
            ])->write();
            \Atwx\Tenancy\TenantResolver::singleton()->setCurrent($tenant);
        }
    }

    protected function tearDown(): void
    {
        if (class_exists(\Atwx\Tenancy\TenantResolver::class)) {
            \Atwx\Tenancy\TenantResolver::singleton()->setCurrent(null);
        }
        parent::tearDown();
    }

    private static function challenge(string $verifier = self::VERIFIER): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private function request(): HTTPRequest
    {
        $request = new HTTPRequest('GET', '/mcp-oauth/authorize');
        $request->addHeader('Host', 'app.example.org');
        return $request;
    }

    /**
     * @return array{0: array<string, mixed>, 1: string} the client and a code
     */
    private function codeFor(string $method = 'none', string $redirect = 'https://chat.example.com/callback'): array
    {
        $server = OAuthServer::singleton();
        $client = $server->register(['redirect_uris' => [$redirect], 'client_name' => 'Example Chat', 'token_endpoint_auth_method' => $method]);
        $authorization = $server->validateAuthorization([
            'client_id' => $client['client_id'], 'redirect_uri' => $redirect, 'response_type' => 'code',
            'code_challenge' => self::challenge(), 'code_challenge_method' => 'S256', 'state' => 'xyz',
        ], $this->request());
        return [$client, $server->issueCode($authorization, $this->member)];
    }

    public function testMetadataPointsToTheEndpoints(): void
    {
        $server = OAuthServer::singleton();
        $request = $this->request();
        $this->assertStringEndsWith('://app.example.org/mcp', $server->resourceMetadata($request)['resource']);
        $metadata = $server->serverMetadata($request);
        $this->assertStringEndsWith('://app.example.org/mcp-oauth/token', $metadata['token_endpoint']);
        $this->assertSame(['S256'], $metadata['code_challenge_methods_supported']);
        $this->assertStringEndsWith('/.well-known/oauth-protected-resource/mcp', $server->resourceMetadataUrl($request));
    }

    public function testLeavesOauthToTheSignInModule(): void
    {
        // bigfork/silverstripe-oauth answers /oauth/callback; a rule "oauth"
        // of this module would come first and break signing in with Google & co.
        $rules = \SilverStripe\Control\Director::config()->get('rules');
        foreach ($rules as $pattern => $controller) {
            if ($controller === OAuthController::class) {
                $this->assertStringStartsNotWith('oauth', (string) $pattern);
            }
        }
        $this->assertSame(OAuthController::class, $rules['mcp-oauth'] ?? null);
    }

    public function testRegistrationChecksRedirectUris(): void
    {
        $server = OAuthServer::singleton();
        foreach (['http://evil.example.com/cb', 'javascript:alert(1)', 'https://a.example.com/cb#x'] as $uri) {
            try {
                $server->register(['redirect_uris' => [$uri]]);
                $this->fail($uri . ' must be refused');
            } catch (OAuthException $e) {
                $this->assertSame('invalid_redirect_uri', $e->error);
            }
        }
        $public = $server->register(['redirect_uris' => ['http://127.0.0.1:47823/callback'], 'token_endpoint_auth_method' => 'none']);
        $this->assertArrayNotHasKey('client_secret', $public);
        $confidential = $server->register(['redirect_uris' => ['https://chat.example.com/cb', 'com.example.app:/cb']]);
        $this->assertSame('client_secret_basic', $confidential['token_endpoint_auth_method']);
        $this->assertNotEmpty($confidential['client_secret']);
        // Loopback redirects match on any port (native apps).
        $client = OAuthClient::byClientID($public['client_id']);
        $this->assertSame('http://127.0.0.1:51000/callback', $client?->matchRedirectUri('http://127.0.0.1:51000/callback'));
        $this->assertNull($client?->matchRedirectUri('http://127.0.0.1:51000/other'));
    }

    public function testAuthorizationNeedsPkceAndARegisteredRedirect(): void
    {
        $server = OAuthServer::singleton();
        $client = $server->register(['redirect_uris' => ['https://chat.example.com/cb'], 'token_endpoint_auth_method' => 'none']);
        $base = ['client_id' => $client['client_id'], 'redirect_uri' => 'https://chat.example.com/cb', 'response_type' => 'code'];
        try {
            $server->validateAuthorization($base, $this->request());
            $this->fail('PKCE is required');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_request', $e->error);
            $this->assertSame('https://chat.example.com/cb', $e->redirectUri, 'the client is told');
        }
        try {
            $server->validateAuthorization(['redirect_uri' => 'https://evil.example.com/cb'] + $base, $this->request());
            $this->fail('unregistered redirect');
        } catch (OAuthException $e) {
            $this->assertNull($e->redirectUri, 'never redirect to an unregistered address');
        }
    }

    public function testCodeBecomesAPersonalTokenOnce(): void
    {
        [$client, $code] = $this->codeFor();
        $server = OAuthServer::singleton();
        try {
            $server->exchange(['grant_type' => 'authorization_code', 'code' => $code, 'client_id' => $client['client_id'], 'code_verifier' => str_repeat('x', 50)]);
            $this->fail('wrong verifier');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_grant', $e->error);
        }
        // A failed attempt used the code up.
        [$client, $code] = $this->codeFor();
        $token = $server->exchange(['grant_type' => 'authorization_code', 'code' => $code, 'client_id' => $client['client_id'], 'code_verifier' => self::VERIFIER, 'redirect_uri' => 'https://chat.example.com/callback']);
        $this->assertSame('Bearer', $token['token_type']);
        $request = new HTTPRequest('POST', '/mcp');
        $request->addHeader('Authorization', 'Bearer ' . $token['access_token']);
        $this->assertSame(ApiAuth::OK, ApiAuth::create()->authenticate($request));
        $stored = ApiToken::fromRequest($request);
        $this->assertSame('Example Chat', $stored?->Label);
        $this->assertSame((int) OAuthClient::byClientID($client['client_id'])?->ID, (int) $stored?->OAuthClientID);

        $this->expectException(OAuthException::class);
        $server->exchange(['grant_type' => 'authorization_code', 'code' => $code, 'client_id' => $client['client_id'], 'code_verifier' => self::VERIFIER]);
    }

    public function testConfidentialClientsAuthenticateAndReconnectingReplacesTheToken(): void
    {
        [$client, $code] = $this->codeFor('client_secret_basic');
        $server = OAuthServer::singleton();
        try {
            $server->exchange(['grant_type' => 'authorization_code', 'code' => $code, 'code_verifier' => self::VERIFIER], $client['client_id'], 'wrong');
            $this->fail('secret required');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_client', $e->error);
        }
        $authorization = $server->validateAuthorization([
            'client_id' => $client['client_id'], 'response_type' => 'code', 'code_challenge' => self::challenge(), 'code_challenge_method' => 'S256',
        ], $this->request());
        $server->exchange(['grant_type' => 'authorization_code', 'code' => $server->issueCode($authorization, $this->member), 'code_verifier' => self::VERIFIER], $client['client_id'], $client['client_secret']);
        $server->exchange(['grant_type' => 'authorization_code', 'code' => $server->issueCode($authorization, $this->member), 'code_verifier' => self::VERIFIER], $client['client_id'], $client['client_secret']);
        $this->assertSame(1, ApiToken::get()->filter(['MemberID' => $this->member->ID, 'OAuthClientID' => OAuthClient::byClientID($client['client_id'])?->ID])->count());
    }

    public function testExpiredCodesAreRefused(): void
    {
        DBDatetime::set_mock_now('2026-12-01 12:00:00');
        [$client, $code] = $this->codeFor();
        DBDatetime::set_mock_now('2026-12-01 12:10:01');
        try {
            OAuthServer::singleton()->exchange(['grant_type' => 'authorization_code', 'code' => $code, 'client_id' => $client['client_id'], 'code_verifier' => self::VERIFIER]);
            $this->fail('expired');
        } catch (OAuthException $e) {
            $this->assertSame('invalid_grant', $e->error);
        } finally {
            DBDatetime::clear_mock_now();
        }
    }
}

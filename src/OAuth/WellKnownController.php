<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;

/**
 * Discovery documents for MCP clients: protected resource metadata (RFC 9728,
 * also under the resource's path, e.g. /.well-known/oauth-protected-resource/mcp)
 * and authorization server metadata (RFC 8414).
 */
class WellKnownController extends Controller
{
    private static $url_handlers = [
        'oauth-protected-resource//$Path' => 'protectedResource',
        'oauth-authorization-server//$Path' => 'authorizationServer',
    ];

    private static $allowed_actions = ['protectedResource', 'authorizationServer'];

    public function handleRequest(HTTPRequest $request): HTTPResponse
    {
        if (!OAuthServer::singleton()->enabled()) {
            return HTTPResponse::create('Not found', 404);
        }
        if ($request->httpMethod() === 'OPTIONS') {
            return OAuthController::cors(HTTPResponse::create('', 204));
        }
        return parent::handleRequest($request);
    }

    public function protectedResource(HTTPRequest $request): HTTPResponse
    {
        return $this->json(OAuthServer::singleton()->resourceMetadata($request));
    }

    public function authorizationServer(HTTPRequest $request): HTTPResponse
    {
        return $this->json(OAuthServer::singleton()->serverMetadata($request));
    }

    /**
     * @param array<string, mixed> $data
     */
    private function json(array $data): HTTPResponse
    {
        return OAuthController::cors(HTTPResponse::create((string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))
            ->addHeader('Content-Type', 'application/json')
            ->addHeader('Cache-Control', 'public, max-age=3600'));
    }
}

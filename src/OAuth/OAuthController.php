<?php

declare(strict_types=1);

namespace Atwx\RestApi\OAuth;

use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\i18n\i18n;
use SilverStripe\Model\ArrayData;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

/**
 * OAuth endpoints for MCP clients (see OAuthServer): `register` (dynamic
 * client registration), `authorize` (login and consent page) and `token`.
 *
 * The consent buttons are links carrying a one-time value kept in the
 * session, not a form: a redirect to the program after a form post would be
 * blocked by a `form-action 'self'` content security policy.
 */
class OAuthController extends Controller
{
    private static $url_handlers = [
        'register' => 'register',
        'authorize' => 'authorize',
        'token' => 'token',
    ];

    private static $allowed_actions = ['register', 'authorize', 'token'];

    private const SESSION = 'RestApi_OAuthConsent';

    public function handleRequest(HTTPRequest $request): HTTPResponse
    {
        if (!OAuthServer::singleton()->enabled()) {
            return HTTPResponse::create('Not found', 404);
        }
        if ($request->httpMethod() === 'OPTIONS') {
            return self::cors(HTTPResponse::create('', 204));
        }
        return parent::handleRequest($request);
    }

    public function register(HTTPRequest $request): HTTPResponse
    {
        if (!$request->isPOST()) {
            return $this->jsonError('invalid_request', 'Use POST with a JSON body.', 405);
        }
        $metadata = json_decode((string) $request->getBody(), true);
        if (!is_array($metadata) || strlen((string) $request->getBody()) > 20000) {
            return $this->jsonError('invalid_client_metadata', 'The body must be a JSON object.');
        }
        try {
            return $this->json(OAuthServer::singleton()->register($metadata), 201);
        } catch (OAuthException $e) {
            return $this->jsonError($e->error, $e->getMessage(), $e->status);
        }
    }

    public function token(HTTPRequest $request): HTTPResponse
    {
        if (!$request->isPOST()) {
            return $this->jsonError('invalid_request', 'Use POST.', 405);
        }
        $params = $request->postVars();
        if ($params === [] && str_contains((string) $request->getHeader('Content-Type'), 'json')) {
            $params = (array) json_decode((string) $request->getBody(), true);
        }
        [$user, $password] = [null, null];
        if (preg_match('/^Basic\s+(\S+)$/i', (string) $request->getHeader('Authorization'), $match)) {
            $pair = explode(':', (string) base64_decode($match[1], true), 2);
            [$user, $password] = [urldecode($pair[0]), urldecode($pair[1] ?? '')];
        }
        try {
            return $this->json(OAuthServer::singleton()->exchange($params, $user, $password));
        } catch (OAuthException $e) {
            $response = $this->jsonError($e->error, $e->getMessage(), $e->status);
            return $user !== null && $e->status === 401 ? $response->addHeader('WWW-Authenticate', 'Basic') : $response;
        }
    }

    public function authorize(HTTPRequest $request): HTTPResponse
    {
        $server = OAuthServer::singleton();
        $session = $request->getSession();
        $nonce = (string) $request->getVar('consent');
        $member = Security::getCurrentUser();

        if ($nonce !== '') {
            // The member decided: the request comes from the session, not from the link.
            $pending = $session->get(self::SESSION . '.' . $nonce);
            $session->clear(self::SESSION . '.' . $nonce);
            if (!is_array($pending) || !$member || (int) ($pending['member'] ?? 0) !== (int) $member->ID) {
                return $this->page(['Error' => _t(self::class . '.EXPIRED', 'This request has expired. Please start connecting again in the program.')], 400);
            }
            try {
                $authorization = $server->validateAuthorization((array) $pending['params'], $request);
            } catch (OAuthException $e) {
                return $this->fail($e, $request);
            }
            if ($request->getVar('decision') !== 'allow') {
                return $this->redirect($server->redirectTo($authorization['redirect_uri'], ['error' => 'access_denied', 'state' => $authorization['state']], $request));
            }
            $code = $server->issueCode($authorization, $member);
            return $this->redirect($server->redirectTo($authorization['redirect_uri'], ['code' => $code, 'state' => $authorization['state']], $request));
        }

        $params = $request->getVars();
        unset($params['url'], $params['flush']);
        try {
            $authorization = $server->validateAuthorization($params, $request);
        } catch (OAuthException $e) {
            return $this->fail($e, $request);
        }
        if (!$member) {
            return $this->redirect(Security::login_url() . '?BackURL=' . rawurlencode($server->endpoint('authorize') . '?' . http_build_query($params)));
        }
        if (!$server->canAuthorize($member)) {
            return $this->page(['Error' => _t(self::class . '.NOT_ALLOWED', 'Your account cannot connect programs here.')], 403);
        }
        $nonce = bin2hex(random_bytes(16));
        $session->set(self::SESSION . '.' . $nonce, ['params' => $params, 'member' => (int) $member->ID]);
        $base = $server->endpoint('authorize') . '?consent=' . $nonce;
        return $this->page($server->consentData($authorization['client'], $member) + [
            'AllowLink' => $base . '&decision=allow',
            'DenyLink' => $base . '&decision=deny',
        ]);
    }

    private function fail(OAuthException $e, HTTPRequest $request): HTTPResponse
    {
        if ($e->redirectUri !== null) {
            return $this->redirect(OAuthServer::singleton()->redirectTo($e->redirectUri, [
                'error' => $e->error, 'error_description' => $e->getMessage(), 'state' => $e->state,
            ], $request));
        }
        return $this->page(['Error' => $e->getMessage()], 400);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function page(array $data, int $status = 200): HTTPResponse
    {
        $data += ['AppName' => OAuthServer::singleton()->appName(), 'Lang' => str_replace('_', '-', i18n::get_locale())];
        $body = ArrayData::create($data)->renderWith(['Atwx\\RestApi\\OAuth\\Consent']);
        return HTTPResponse::create((string) $body, $status)
            ->addHeader('Content-Type', 'text/html; charset=utf-8')
            ->addHeader('Cache-Control', 'no-store')
            ->addHeader('X-Frame-Options', 'DENY');
    }

    /**
     * @param array<string, mixed> $data
     */
    private function json(array $data, int $status = 200): HTTPResponse
    {
        return self::cors(HTTPResponse::create((string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $status)
            ->addHeader('Content-Type', 'application/json')
            ->addHeader('Cache-Control', 'no-store')
            ->addHeader('Pragma', 'no-cache'));
    }

    private function jsonError(string $error, string $description, int $status = 400): HTTPResponse
    {
        return $this->json(['error' => $error, 'error_description' => $description], $status);
    }

    /**
     * Browser-based MCP clients call these endpoints from their own origin.
     */
    public static function cors(HTTPResponse $response): HTTPResponse
    {
        return $response
            ->addHeader('Access-Control-Allow-Origin', '*')
            ->addHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            ->addHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, MCP-Protocol-Version');
    }
}

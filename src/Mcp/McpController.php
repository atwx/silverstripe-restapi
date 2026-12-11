<?php

declare(strict_types=1);

namespace Atwx\RestApi\Mcp;

use Atwx\RestApi\ApiAuth;
use Atwx\RestApi\Exception\ForbiddenException;
use Atwx\RestApi\Exception\NotFoundException;
use Psr\Log\LoggerInterface;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Core\Validation\ValidationException;
use SilverStripe\Security\Member;
use Throwable;

/**
 * Model Context Protocol endpoint (Streamable HTTP, JSON responses only):
 * JSON-RPC 2.0 over POST.
 *
 * Authentication is a personal bearer token; every call acts as the token's
 * member. The tools come from the configured ToolProvider:
 *
 * ```yaml
 * Atwx\RestApi\Mcp\McpController:
 *   server_name: myapp
 *   instructions: 'What this server is about …'
 *   tool_provider: App\Mcp\ToolRegistry
 * ```
 */
class McpController extends Controller
{
    private static $url_handlers = [
        '' => 'index',
    ];

    private static $allowed_actions = [
        'index',
    ];

    /**
     * Protocol versions this server speaks, newest first.
     */
    private static array $protocol_versions = ['2025-06-18', '2025-03-26', '2024-11-05'];

    private static string $server_name = 'silverstripe';

    private static string $server_version = '1.0';

    private static string $instructions = '';

    /**
     * @var class-string<ToolProvider>|null
     */
    private static ?string $tool_provider = null;

    public function index(HTTPRequest $request): HTTPResponse
    {
        if (!$request->isPOST()) {
            return $this->json($this->errorBody(null, -32000, 'This endpoint speaks JSON-RPC over POST.'), 405)
                ->addHeader('Allow', 'POST');
        }
        $member = $this->authenticate($request);
        if (!$member) {
            // With OAuth on, the header tells clients where to sign in (RFC 9728).
            $server = \Atwx\RestApi\OAuth\OAuthServer::singleton();
            $challenge = $server->enabled() ? sprintf('Bearer resource_metadata="%s"', $server->resourceMetadataUrl($request)) : 'Bearer';
            return $this->json($this->errorBody(null, -32001, 'A valid bearer token is required.'), 401)
                ->addHeader('WWW-Authenticate', $challenge);
        }

        $payload = json_decode((string) $request->getBody(), true);
        if (!is_array($payload)) {
            return $this->json($this->errorBody(null, -32700, 'Parse error'));
        }
        $tools = $this->toolProvider($member);

        // A batch is a list of calls; a single call is an object.
        if (array_is_list($payload)) {
            $responses = array_values(array_filter(array_map(
                fn ($call) => is_array($call) ? $this->handleCall($call, $tools) : null,
                $payload
            )));
            return $responses ? $this->json($responses) : HTTPResponse::create('', 202);
        }
        $response = $this->handleCall($payload, $tools);
        return $response ? $this->json($response) : HTTPResponse::create('', 202);
    }

    protected function toolProvider(Member $member): ToolProvider
    {
        $class = static::config()->get('tool_provider');
        if (!$class || !is_a($class, ToolProvider::class, true)) {
            throw new \LogicException('Configure ' . static::class . '.tool_provider with a ToolProvider class.');
        }
        return $class::forMember($member);
    }

    /**
     * @return array|null null for notifications, which get no answer
     */
    private function handleCall(array $call, ToolProvider $tools): ?array
    {
        if (!array_key_exists('id', $call)) {
            return null;
        }
        $id = $call['id'];
        $params = (array) ($call['params'] ?? []);
        try {
            $result = match ((string) ($call['method'] ?? '')) {
                'initialize' => $this->initialize($params),
                'ping' => (object) [],
                'tools/list' => ['tools' => $tools->definitions()],
                'tools/call' => $this->callTool($params, $tools),
                default => null,
            };
            if ($result === null) {
                return $this->errorBody($id, -32601, 'Method not found');
            }
            return ['jsonrpc' => '2.0', 'id' => $id, 'result' => $result];
        } catch (Throwable $e) {
            Injector::inst()->get(LoggerInterface::class)
                ->error('MCP failure: ' . $e->getMessage(), ['exception' => $e]);
            return $this->errorBody($id, -32603, Director::isDev() ? $e->getMessage() : 'Internal error.');
        }
    }

    private function initialize(array $params): array
    {
        $versions = (array) static::config()->get('protocol_versions');
        $requested = (string) ($params['protocolVersion'] ?? '');
        $result = [
            'protocolVersion' => in_array($requested, $versions, true) ? $requested : $versions[0],
            'capabilities' => ['tools' => (object) []],
            'serverInfo' => [
                'name' => (string) static::config()->get('server_name'),
                'version' => (string) static::config()->get('server_version'),
            ],
        ];
        $instructions = (string) static::config()->get('instructions');
        if ($instructions !== '') {
            $result['instructions'] = $instructions;
        }
        return $result;
    }

    private function callTool(array $params, ToolProvider $tools): array
    {
        $name = (string) ($params['name'] ?? '');
        $arguments = (array) ($params['arguments'] ?? []);
        try {
            $result = $tools->call($name, $arguments);
        } catch (ValidationException $e) {
            return $this->toolError(implode(' ', array_column($e->getResult()->getMessages(), 'message')));
        } catch (NotFoundException | ForbiddenException | \InvalidArgumentException $e) {
            // Reported in the result, not as a protocol error, so the model can adjust.
            return $this->toolError($e->getMessage());
        }
        return [
            'content' => [[
                'type' => 'text',
                'text' => json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ]],
        ];
    }

    private function toolError(string $message): array
    {
        return ['content' => [['type' => 'text', 'text' => $message]], 'isError' => true];
    }

    private function authenticate(HTTPRequest $request): ?Member
    {
        $auth = ApiAuth::create();
        return $auth->authenticate($request) === ApiAuth::OK ? $auth->token()->Member() : null;
    }

    private function errorBody(mixed $id, int $code, string $message): array
    {
        return ['jsonrpc' => '2.0', 'id' => $id, 'error' => ['code' => $code, 'message' => $message]];
    }

    private function json(array $data, int $status = 200): HTTPResponse
    {
        return HTTPResponse::create(json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $status)
            ->addHeader('Content-Type', 'application/json')
            ->addHeader('Cache-Control', 'no-store');
    }
}

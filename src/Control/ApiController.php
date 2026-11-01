<?php

declare(strict_types=1);

namespace Atwx\RestApi\Control;

use Atwx\RestApi\ApiAuth;
use Atwx\RestApi\Exception\ForbiddenException;
use Atwx\RestApi\Exception\NotFoundException;
use Atwx\RestApi\Model\ApiToken;
use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Validation\ValidationException;
use SilverStripe\Security\Member;

/**
 * Base of a JSON API. Every request authenticates with a personal token
 * ("Authorization: Bearer <token>") and acts as the token's member. No session
 * or cookie is involved, so no CSRF token either.
 *
 * Errors are JSON: {error, fields?} with 400, 401, 403, 404, 405 or 422.
 */
abstract class ApiController extends Controller
{
    /**
     * Upper bound and default for ?limit= in page().
     */
    private static int $max_page_size = 500;

    private static int $default_page_size = 100;

    private ?ApiToken $token = null;

    public function handleRequest(HTTPRequest $request): HTTPResponse
    {
        $auth = ApiAuth::create();
        $status = $auth->authenticate($request);
        if ($status === ApiAuth::UNAUTHENTICATED) {
            return $this->error('Invalid or missing token.', 401)->addHeader('WWW-Authenticate', 'Bearer');
        }
        if ($status === ApiAuth::WRONG_CONTEXT) {
            return $this->error('Token does not belong to this tenant.', 403);
        }
        $this->token = $auth->token();
        try {
            $response = parent::handleRequest($request);
        } catch (NotFoundException $e) {
            return $this->error($e->getMessage(), 404);
        } catch (ForbiddenException $e) {
            return $this->error($e->getMessage(), 403);
        } catch (ValidationException $e) {
            return $this->validationError($e);
        } catch (\InvalidArgumentException $e) {
            return $this->error($e->getMessage(), 422);
        } catch (HTTPResponse_Exception $e) {
            $response = $e->getResponse();
        }
        // Errors raised by the framework (404 for unknown routes etc.) are HTML.
        $type = (string) $response->getHeader('Content-Type');
        if ($response->getStatusCode() >= 400 && !str_contains($type, 'json')) {
            $text = trim(strip_tags((string) $response->getBody()));
            $message = $text !== '' && mb_strlen($text) < 300 ? $text : $response->getStatusDescription();
            // Don't reveal routing internals ("Action 'x' isn't available on class …").
            if ($response->getStatusCode() === 404) {
                $message = 'Not found.';
            }
            return $this->error($message ?: 'Error', $response->getStatusCode());
        }
        return $response;
    }

    protected function token(): ApiToken
    {
        return $this->token;
    }

    protected function member(): Member
    {
        return $this->token->Member();
    }

    /**
     * Rejects the request unless the token allows the scope.
     */
    protected function requireScope(string $scope): void
    {
        if (!$this->token()->hasScope($scope)) {
            throw new ForbiddenException("The token lacks the scope \"$scope\".");
        }
    }

    protected function json(mixed $data, int $status = 200): HTTPResponse
    {
        $body = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        return HTTPResponse::create($body, $status)
            ->addHeader('Content-Type', 'application/json; charset=utf-8')
            ->addHeader('Cache-Control', 'no-store');
    }

    protected function error(string $message, int $status, array $extra = []): HTTPResponse
    {
        return $this->json(['error' => $message] + $extra, $status);
    }

    /**
     * Decoded JSON body; an empty body is an empty object.
     */
    protected function body(HTTPRequest $request): array
    {
        $raw = trim((string) $request->getBody());
        if ($raw === '') {
            return [];
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            $this->httpError(400, 'Invalid JSON.');
        }
        return $data;
    }

    /**
     * Paginated list envelope: {items, total, limit, offset}.
     *
     * @param iterable<mixed> $list a DataList or array
     */
    protected function page(HTTPRequest $request, iterable $list, callable $map): HTTPResponse
    {
        $max = (int) static::config()->get('max_page_size');
        $limit = max(1, min($max, (int) ($request->getVar('limit') ?: static::config()->get('default_page_size'))));
        $offset = max(0, (int) $request->getVar('offset'));
        if (is_array($list)) {
            $total = count($list);
            $items = array_slice($list, $offset, $limit);
        } else {
            $total = $list->count();
            $items = $list->limit($limit, $offset);
        }
        $data = [];
        foreach ($items as $item) {
            $data[] = $map($item);
        }
        return $this->json(['items' => $data, 'total' => $total, 'limit' => $limit, 'offset' => $offset]);
    }

    protected function methodNotAllowed(): HTTPResponse
    {
        return $this->error('Method not allowed.', 405);
    }

    private function validationError(ValidationException $e): HTTPResponse
    {
        $fields = [];
        $messages = [];
        foreach ($e->getResult()->getMessages() as $message) {
            $messages[] = $message['message'];
            if (!empty($message['fieldName'])) {
                $fields[$message['fieldName']] = $message['message'];
            }
        }
        return $this->error(implode(' ', $messages) ?: 'Validation failed.', 422, ['fields' => $fields]);
    }
}

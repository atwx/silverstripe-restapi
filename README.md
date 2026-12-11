# silverstripe-restapi

Building blocks for JSON APIs and MCP endpoints in Silverstripe 6 apps:

- `ApiToken`: personal access tokens. Only a SHA-256 hash is stored, the plain
  token (`<prefix><40 hex>`) is shown once. Optional scopes and expiry.
- `ApiAuth`: bearer authentication; logs in the token's member for the request.
- `ApiController`: abstract JSON controller (errors `{error, fields?}`,
  pagination `{items, total, limit, offset}`, JSON body, validation → 422).
- `FindsRecords`: load records by ID, invisible ones are reported as missing.
- `Mcp\McpController`: Model Context Protocol endpoint (Streamable HTTP, JSON
  responses) with tools from a `ToolProvider`.
- `OAuth\OAuthServer`: OAuth 2.1 for MCP clients (Mistral, claude.ai, …):
  discovery documents, dynamic client registration, authorization code with
  PKCE, consent page. The token is an ordinary `ApiToken`. Off by default.
- `sake tasks:create-api-token --email=… --label=… [--scopes=…] [--expires=…] [--tenant=…]`

With [`atwx/silverstripe-tenancy`](https://github.com/atwx/silverstripe-tenancy)
installed, tokens are bound to a tenant: valid only while the member may access
it, the tenant is resolved from the token (`ApiTokenStrategy`, appended to the
resolver strategies), and a token is rejected in any other tenant.
Issue such tokens with `TenantTokens::issue($member, $tenant, $label)`.

## Usage

```php
class NotesApiController extends \Atwx\RestApi\Control\ApiController
{
    use \Atwx\RestApi\FindsRecords;

    private static $url_handlers = ['$ID' => 'handleNote'];
    private static $allowed_actions = ['handleNote'];

    public function handleNote(HTTPRequest $request): HTTPResponse
    {
        $note = $this->findVisible(Note::class, $request->param('ID'));
        if ($request->isPATCH()) {
            $this->requireScope('write');
            // …
        }
        return $this->json(['id' => $note->ID, 'title' => $note->Title]);
    }
}
```

```yaml
SilverStripe\Control\Director:
  rules:
    'api/v1/notes': 'App\Api\NotesApiController'
    'mcp': 'Atwx\RestApi\Mcp\McpController'

Atwx\RestApi\Model\ApiToken:
  prefix: 'app_'            # default 'tok_'

Atwx\RestApi\Mcp\McpController:
  server_name: 'myapp'
  instructions: 'What this server is about …'
  tool_provider: App\Mcp\Tools   # implements Atwx\RestApi\Mcp\ToolProvider
```

Tools throw `NotFoundException`, `ForbiddenException`, `InvalidArgumentException`
or `ValidationException` for failures the caller can fix; they are returned as
tool results with `isError: true`, so the model can correct itself.

Connect Claude Code:

```sh
claude mcp add --transport http myapp https://<host>/mcp --header "Authorization: Bearer app_…"
```

## OAuth for MCP clients

```yaml
Atwx\RestApi\OAuth\OAuthServer:
  enabled: true
  app_name: 'myapp'        # shown on the consent page
  resource_path: 'mcp'     # path of the MCP endpoint
```

Endpoints: `/.well-known/oauth-protected-resource[/mcp]` (RFC 9728),
`/.well-known/oauth-authorization-server` (RFC 8414), `/mcp-oauth/register`
(RFC 7591), `/mcp-oauth/authorize` (login, then consent), `/mcp-oauth/token`.
Not under `/oauth`, where `bigfork/silverstripe-oauth` (sign-in with Google &
co.) has its callback. The 401 of
the MCP endpoint names the resource metadata in `WWW-Authenticate`, so a client
only needs the MCP address.

- Codes live ten minutes, are used once and need PKCE (S256).
- Redirect URIs: https, loopback http (any port) or reverse-domain schemes.
- The token is an `ApiToken` labelled with the program's name and linked to its
  `OAuthClient`; no expiry, no refresh token. Connecting the same program again
  replaces its token. Revoke it like any token.
- With tenancy, the program is connected to the tenant of the host and only its
  members may agree.
- Hooks on `OAuthServer`: `updateCanAuthorize(Member, &$can)`,
  `updateTokenFields(&$fields)`, `updateConsentData(&$data)`,
  `updateOrigin($request, &$origin)`. Override the template
  `Atwx/RestApi/OAuth/Consent.ss` to brand the consent page.
- The consent buttons are links with a one-time value from the session, as a
  `form-action 'self'` CSP blocks redirects after a form post.

## Tests

From a project root with this module installed (DB user needs `CREATE DATABASE`):

```sh
vendor/bin/phpunit vendor/atwx/silverstripe-restapi/tests
```

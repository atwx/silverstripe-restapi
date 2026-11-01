<?php

declare(strict_types=1);

namespace Atwx\RestApi\Mcp;

use SilverStripe\Security\Member;

/**
 * The tools of an MCP server. Created per request for the acting member.
 *
 * Failures a caller can fix (unknown ID, invalid value, not allowed) are
 * thrown as NotFoundException, ForbiddenException, InvalidArgumentException
 * or ValidationException and reported to the model as tool errors.
 */
interface ToolProvider
{
    public static function forMember(Member $member): static;

    /**
     * Tool definitions for tools/list: name, description, inputSchema, …
     *
     * @return array<int, array<string, mixed>>
     */
    public function definitions(): array;

    /**
     * Runs a tool; the result is returned to the model as JSON text.
     *
     * @param array<string, mixed> $arguments
     */
    public function call(string $name, array $arguments): mixed;
}

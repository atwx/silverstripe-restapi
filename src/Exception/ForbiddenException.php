<?php

declare(strict_types=1);

namespace Atwx\RestApi\Exception;

/**
 * The caller may see a record but not do what was asked (reported as 403, or
 * as a tool error over MCP).
 */
class ForbiddenException extends \RuntimeException
{
}

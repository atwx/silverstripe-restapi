<?php

declare(strict_types=1);

namespace Atwx\RestApi\Exception;

/**
 * A record is unknown or not visible to the caller (reported as 404, or as a
 * tool error over MCP).
 */
class NotFoundException extends \RuntimeException
{
}

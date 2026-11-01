<?php

declare(strict_types=1);

namespace Atwx\RestApi;

use Atwx\RestApi\Exception\ForbiddenException;
use Atwx\RestApi\Exception\NotFoundException;
use SilverStripe\ORM\DataObject;

/**
 * Loading records by ID for APIs and MCP tools: records the caller cannot view
 * are reported as missing, so callers cannot probe for them.
 */
trait FindsRecords
{
    /**
     * @template T of DataObject
     * @param class-string<T> $class
     * @return T
     */
    protected function findVisible(string $class, mixed $id): DataObject
    {
        $record = ctype_digit((string) $id) ? $class::get()->byID((int) $id) : null;
        if (!$record || !$record->canView()) {
            throw new NotFoundException('Not found.');
        }
        return $record;
    }

    /**
     * @template T of DataObject
     * @param class-string<T> $class
     * @return T
     */
    protected function findEditable(string $class, mixed $id): DataObject
    {
        $record = $this->findVisible($class, $id);
        if (!$record->canEdit()) {
            throw new ForbiddenException('Not allowed.');
        }
        return $record;
    }
}

<?php

declare(strict_types=1);

namespace Atwx\RestApi\Task;

use Atwx\RestApi\Model\ApiToken;
use Atwx\RestApi\Tenancy\TenantTokens;
use Atwx\Tenancy\Model\Tenant;
use SilverStripe\Dev\BuildTask;
use SilverStripe\PolyExecution\PolyOutput;
use SilverStripe\Security\Member;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;

/**
 * Issues a personal API token. The token is printed once and cannot be shown
 * again. With tenancy, the token is bound to a tenant (default: the default
 * tenant).
 */
class CreateApiTokenTask extends BuildTask
{
    protected static string $commandName = 'create-api-token';

    protected string $title = 'Create API token';

    protected static string $description = 'Issues a personal API token for a member.';

    public function getOptions(): array
    {
        // No shortcuts: options with a shortcut cannot be passed through tasks:remote.
        $options = [
            new InputOption('email', null, InputOption::VALUE_REQUIRED, 'Email of the member'),
            new InputOption('label', null, InputOption::VALUE_REQUIRED, 'Label of the token', 'API'),
            new InputOption('scopes', null, InputOption::VALUE_REQUIRED, 'Comma-separated scopes (default: none)'),
            new InputOption('expires', null, InputOption::VALUE_REQUIRED, 'Expiry date, e.g. 2027-12-31'),
        ];
        if (static::hasTenancy()) {
            $options[] = new InputOption('tenant', null, InputOption::VALUE_REQUIRED, 'Tenant slug (default: default tenant)');
        }
        return $options;
    }

    protected function execute(InputInterface $input, PolyOutput $output): int
    {
        $member = Member::get()->filter('Email', (string) $input->getOption('email'))->first();
        if (!$member) {
            $output->writeln('Unknown member.');
            return Command::FAILURE;
        }
        $fields = ['Scopes' => (string) $input->getOption('scopes')];
        $expires = (string) $input->getOption('expires');
        if ($expires !== '') {
            $time = strtotime($expires);
            if ($time === false) {
                $output->writeln('Invalid expiry date.');
                return Command::FAILURE;
            }
            $fields['ExpiresAt'] = date('Y-m-d H:i:s', $time);
        }
        $label = (string) $input->getOption('label');

        if (!static::hasTenancy()) {
            [, $plain] = ApiToken::issue($member, $label, $fields);
            $output->writeln($plain);
            return Command::SUCCESS;
        }
        $slug = (string) $input->getOption('tenant');
        $tenant = $slug !== ''
            ? Tenant::get()->filter('Slug', $slug)->first()
            : Tenant::get()->filter('IsDefault', true)->first();
        if (!$tenant) {
            $output->writeln('Unknown tenant.');
            return Command::FAILURE;
        }
        if (!$tenant->canAccess($member)) {
            $output->writeln('The member has no access to this tenant.');
            return Command::FAILURE;
        }
        [, $plain] = TenantTokens::issue($member, $tenant, $label, $fields);
        $output->writeln($plain);
        return Command::SUCCESS;
    }

    protected static function hasTenancy(): bool
    {
        return class_exists(Tenant::class);
    }
}

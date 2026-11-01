<?php

declare(strict_types=1);

namespace Atwx\RestApi\Tests;

use Atwx\RestApi\ApiAuth;
use Atwx\RestApi\Model\ApiToken;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

class ApiTokenTest extends SapphireTest
{
    protected $usesDatabase = true;

    /**
     * With tenancy installed, a token is valid only for a tenant its member belongs to.
     *
     * @return array{ApiToken, string}
     */
    private function issue(Member $member, string $label, array $fields = []): array
    {
        if (class_exists(\Atwx\Tenancy\Model\Tenant::class)) {
            $tenant = \Atwx\Tenancy\Model\Tenant::create(['Title' => $label, 'Slug' => 'token-' . $member->ID]);
            $tenant->write();
            \Atwx\Tenancy\Model\TenantMembership::create([
                'TenantID' => $tenant->ID,
                'MemberID' => $member->ID,
                'Role' => \Atwx\Tenancy\Model\TenantMembership::config()->get('default_role'),
            ])->write();
            $fields['TenantID'] = $tenant->ID;
        }
        return ApiToken::issue($member, $label, $fields);
    }

    private function request(string $plain): HTTPRequest
    {
        $request = new HTTPRequest('GET', '/');
        $request->addHeader('Authorization', 'Bearer ' . $plain);
        return $request;
    }

    public function testOnlyTheHashIsStoredAndTheTokenIsFound(): void
    {
        $member = Member::create(['Email' => 'a@example.org']);
        $member->write();
        [$token, $plain] = $this->issue($member, 'Test');
        $this->assertStringStartsWith(ApiToken::config()->get('prefix'), $plain);
        $this->assertNotSame($plain, $token->TokenHash);
        $this->assertSame((int) $token->ID, (int) ApiToken::fromRequest($this->request($plain))?->ID);
        $this->assertNull(ApiToken::fromRequest($this->request($plain . '0')));
        $this->assertNull(ApiToken::fromRequest(new HTTPRequest('GET', '/')));
    }

    public function testExpiredTokensAreRejected(): void
    {
        $member = Member::create(['Email' => 'b@example.org']);
        $member->write();
        DBDatetime::set_mock_now('2026-11-01 12:00:00');
        [, $plain] = $this->issue($member, 'Test', ['ExpiresAt' => '2026-11-02 00:00:00']);
        $this->assertNotNull(ApiToken::fromRequest($this->request($plain)));
        DBDatetime::set_mock_now('2026-11-02 00:00:01');
        $this->assertNull(ApiToken::fromRequest($this->request($plain)));
        DBDatetime::clear_mock_now();
    }

    public function testScopes(): void
    {
        $member = Member::create(['Email' => 'c@example.org']);
        $member->write();
        [$all] = ApiToken::issue($member, 'All');
        [$read] = ApiToken::issue($member, 'Read', ['Scopes' => 'read, export']);
        $this->assertTrue($all->hasScope('write'));
        $this->assertTrue($read->hasScope('export'));
        $this->assertFalse($read->hasScope('write'));
    }

    public function testTokensOfDeletedMembersDoNotAuthenticate(): void
    {
        $member = Member::create(['Email' => 'd@example.org']);
        $member->write();
        [, $plain] = $this->issue($member, 'Test');
        $member->delete();
        $this->assertSame(ApiAuth::UNAUTHENTICATED, ApiAuth::create()->authenticate($this->request($plain)));
    }
}

<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-q869-8pp7-f9fg')]
final class Scheb2faSharedContextTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faBrowser;

    /**
     * @return array<string, array{bool}>
     */
    public static function securitySystemProvider(): array
    {
        return [
            'legacy security system (Pimcore 10 admin)' => [false],
            'authenticator manager' => [true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testSharedContextFirewallWithoutTwoFactorDoesNotServeTheUserBeforeTheSecondFactor(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, context: 'shared'));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertTwoFactorStillPending(response: $session->get(path: '/api/whoami'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testSharedContextFirewallWithoutTwoFactorRefusesAPostBeforeTheSecondFactor(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, context: 'shared'));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertTwoFactorStillPending(response: $session->post(path: '/api/whoami'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testControlPublicPathOfTheSharedContextFirewallStaysOpenBeforeTheSecondFactor(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, context: 'shared'));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertServedTo(response: $session->get(path: '/api/login'), content: \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faController::LOGIN_FORM);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testControlSharedContextFirewallServesTheUserAfterTheSecondFactor(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, context: 'shared'));
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: '424242');

        self::assertServedTo(response: $session->get(path: '/api/whoami'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testControlFirewallWithItsOwnContextStaysAnonymous(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, context: 'api'));
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: '424242');

        self::assertServedTo(response: $session->get(path: '/api/whoami'), content: \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faController::ANONYMOUS);
    }

    /**
     * @return array<string, mixed>
     */
    private static function security(bool $authenticatorManager, string $context): array
    {
        $public = $authenticatorManager ? 'PUBLIC_ACCESS' : 'IS_AUTHENTICATED_ANONYMOUSLY';

        return [
            'enable_authenticator_manager' => $authenticatorManager,
            'firewalls' => [
                'main' => \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faKernel::firewall(area: 'main', authenticatorManager: $authenticatorManager, twoFactor: []),
                'api' => \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faKernel::firewall(area: 'api', authenticatorManager: $authenticatorManager, twoFactor: null, context: $context, formLogin: false),
            ],
            'access_control' => [
                ['path' => '^/main/login', 'roles' => $public],
                ['path' => '^/main/2fa', 'roles' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'],
                ['path' => '^/main/', 'roles' => 'ROLE_USER'],
                ['path' => '^/api/login', 'roles' => $public],
            ],
        ];
    }
}

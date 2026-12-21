<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-mm2v-6mcw-h2p4')]
final class Scheb2faIsAuthenticatedTest extends \PHPUnit\Framework\TestCase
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
    public function testAccessControlIsAuthenticatedIsNotGrantedWhileTwoFactorIsInProgress(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/authenticated'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testAllowIfIsAuthenticatedExpressionIsNotGrantedWhileTwoFactorIsInProgress(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/expression'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testIsGrantedIsAuthenticatedIsDeniedWhileTwoFactorIsInProgress(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertServedTo(response: $session->get(path: '/main/is-granted'), content: 'denied');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testControlIsAuthenticatedIsGrantedAfterTheSecondFactor(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager));
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: '424242');

        self::assertServedTo(response: $session->get(path: '/main/authenticated'));
        self::assertServedTo(response: $session->get(path: '/main/expression'));
        self::assertServedTo(response: $session->get(path: '/main/is-granted'), content: 'granted');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testControlRoleProtectedPathStaysClosedWhileTwoFactorIsInProgress(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager));
        $session->logInAndOpenTwoFactorForm(area: 'main');

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));
    }

    /**
     * @return array<string, mixed>
     */
    private static function security(bool $authenticatorManager): array
    {
        $public = $authenticatorManager ? 'PUBLIC_ACCESS' : 'IS_AUTHENTICATED_ANONYMOUSLY';

        return [
            'enable_authenticator_manager' => $authenticatorManager,
            'firewalls' => [
                'main' => \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faKernel::firewall(area: 'main', authenticatorManager: $authenticatorManager, twoFactor: []),
            ],
            'access_control' => [
                ['path' => '^/main/login', 'roles' => $public],
                ['path' => '^/main/2fa', 'roles' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'],
                ['path' => '^/main/is-granted', 'roles' => $public],
                ['path' => '^/main/authenticated', 'roles' => 'IS_AUTHENTICATED'],
                ['path' => '^/main/expression', 'allow_if' => 'is_authenticated()'],
                ['path' => '^/main/', 'roles' => 'ROLE_USER'],
            ],
        ];
    }
}

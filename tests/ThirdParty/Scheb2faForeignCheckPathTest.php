<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-fgvw-q2h6-f5rx')]
final class Scheb2faForeignCheckPathTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faBrowser;

    private const PROVIDERS = ['first' => '111111', 'second' => '222222'];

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
    public function testCodeOnTheCheckPathOfAnotherFirewallDoesNotCompleteTheTwoFactorProcess(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, mainMultiFactor: false), providers: self::PROVIDERS);
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'shop', code: self::PROVIDERS['first']);

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testOneCodeOnTheCheckPathOfASingleFactorFirewallDoesNotBypassMultiFactor(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, mainMultiFactor: true), providers: self::PROVIDERS);
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'shop', code: self::PROVIDERS['first']);

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));
        self::assertTwoFactorStillPending(response: $session->get(path: '/shop/home'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testControlCodeOnTheOwnCheckPathCompletesTheTwoFactorProcess(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, mainMultiFactor: false), providers: self::PROVIDERS);
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: self::PROVIDERS['first']);

        self::assertServedTo(response: $session->get(path: '/main/home'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('securitySystemProvider')]
    public function testMultiFactorStillNeedsEveryCodeOnTheOwnCheckPathAfterAForeignAttempt(bool $authenticatorManager): void
    {
        $session = $this->browser(security: self::security(authenticatorManager: $authenticatorManager, mainMultiFactor: true), providers: self::PROVIDERS);
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'shop', code: self::PROVIDERS['first']);
        $session->get(path: '/main/2fa');
        $session->submitCode(area: 'main', code: self::PROVIDERS['first']);
        $session->get(path: '/main/2fa');

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));

        $session->get(path: '/main/2fa');
        $session->submitCode(area: 'main', code: self::PROVIDERS['second']);

        self::assertServedTo(response: $session->get(path: '/main/home'));
    }

    /**
     * @return array<string, mixed>
     */
    private static function security(bool $authenticatorManager, bool $mainMultiFactor): array
    {
        $public = $authenticatorManager ? 'PUBLIC_ACCESS' : 'IS_AUTHENTICATED_ANONYMOUSLY';
        $access = [];

        foreach (['main', 'shop'] as $area) {
            $access[] = ['path' => '^/' . $area . '/login', 'roles' => $public];
            $access[] = ['path' => '^/' . $area . '/2fa', 'roles' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'];
            $access[] = ['path' => '^/' . $area . '/', 'roles' => 'ROLE_USER'];
        }

        return [
            'enable_authenticator_manager' => $authenticatorManager,
            'firewalls' => [
                'main' => \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faKernel::firewall(area: 'main', authenticatorManager: $authenticatorManager, twoFactor: ['multi_factor' => $mainMultiFactor]),
                'shop' => \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faKernel::firewall(area: 'shop', authenticatorManager: $authenticatorManager, twoFactor: ['multi_factor' => false]),
            ],
            'access_control' => $access,
        ];
    }
}

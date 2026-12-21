<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-mjv9-m7xm-x45p')]
final class Scheb2faLoginThrottlingTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faBrowser;

    private const CODE = '424242';

    private const WRONG = '000000';

    private const MAX_ATTEMPTS = 3;

    public function testCodesBeyondMaxAttemptsAreThrottled(): void
    {
        $session = $this->browser(security: self::security());
        $session->logInAndOpenTwoFactorForm(area: 'main');

        for ($attempt = 0; $attempt < self::MAX_ATTEMPTS; ++$attempt) {
            $session->submitCode(area: 'main', code: self::WRONG);
        }

        $session->submitCode(area: 'main', code: self::CODE);

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));
    }

    public function testPasswordLoginDoesNotResetTheCodeAttempts(): void
    {
        $session = $this->browser(security: self::security());
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: self::WRONG);
        $session->submitCode(area: 'main', code: self::WRONG);
        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: self::WRONG);
        $session->submitCode(area: 'main', code: self::WRONG);
        $session->submitCode(area: 'main', code: self::CODE);

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));
    }

    public function testControlCodeWithinMaxAttemptsCompletesTheTwoFactorProcess(): void
    {
        $session = $this->browser(security: self::security());
        $session->logInAndOpenTwoFactorForm(area: 'main');

        for ($attempt = 1; $attempt < self::MAX_ATTEMPTS; ++$attempt) {
            $session->submitCode(area: 'main', code: self::WRONG);
        }

        $session->submitCode(area: 'main', code: self::CODE);

        self::assertServedTo(response: $session->get(path: '/main/home'));
    }

    public function testControlPasswordAttemptsStayThrottledByTheirOwnCount(): void
    {
        $session = $this->browser(security: self::security());

        for ($attempt = 0; $attempt < self::MAX_ATTEMPTS; ++$attempt) {
            $session->logInWithWrongPassword(area: 'main');
        }

        $session->logInAndOpenTwoFactorForm(area: 'main');
        $session->submitCode(area: 'main', code: self::CODE);

        self::assertTwoFactorStillPending(response: $session->get(path: '/main/home'));
    }

    /**
     * @return array<string, mixed>
     */
    private static function security(): array
    {
        $firewall = \Portadesign\PimcoreSecurityPatches\Tests\Support\Scheb2faKernel::firewall(area: 'main', authenticatorManager: true, twoFactor: []);
        $firewall['login_throttling'] = ['max_attempts' => self::MAX_ATTEMPTS, 'interval' => '10 minutes'];

        return [
            'enable_authenticator_manager' => true,
            'firewalls' => ['main' => $firewall],
            'access_control' => [
                ['path' => '^/main/login', 'roles' => 'PUBLIC_ACCESS'],
                ['path' => '^/main/2fa', 'roles' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'],
                ['path' => '^/main/', 'roles' => 'ROLE_USER'],
            ],
        ];
    }
}

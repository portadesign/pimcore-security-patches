<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-119791')]
final class TwoFactorResetPermissionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;

    private const ACTOR = 'pd-sec-2fa-actor';

    private const TARGET = 'pd-sec-2fa-target';

    private const RESET = ['required' => true, 'enabled' => false, 'secret' => '', 'type' => 'google'];

    /**
     * @var array<string, bool|string>
     */
    private array $twoFactor;

    protected function setUp(): void
    {
        $this->twoFactor = ['required' => true, 'enabled' => true, 'secret' => bin2hex(random_bytes(8)), 'type' => 'google'];
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->deleteUserByName(self::ACTOR);
        $this->deleteUserByName(self::TARGET);
    }

    public function testUserManagerCannotResetTheSecondFactorOfAnAdmin(): void
    {
        $this->authenticate($this->createUser(self::ACTOR, false));
        $target = $this->createUser(self::TARGET, true);

        try {
            $this->reset($target);
            $this->fail('A non-admin user reset the second factor of an admin.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertEquals($this->twoFactor, $this->storedTwoFactor($target));
    }

    /**
     * @return array<string, array{bool, bool}>
     */
    public static function allowedResetProvider(): array
    {
        return [
            'user manager resets a user' => [false, false],
            'admin resets a user' => [true, false],
            'admin resets an admin' => [true, true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('allowedResetProvider')]
    public function testControlAllowedResetIsStored(bool $actorIsAdmin, bool $targetIsAdmin): void
    {
        $this->authenticate($this->createUser(self::ACTOR, $actorIsAdmin));
        $target = $this->createUser(self::TARGET, $targetIsAdmin);

        $this->assertSame(200, $this->reset($target)->getStatusCode());
        $this->assertEquals(self::RESET, $this->storedTwoFactor($target));
    }

    private function reset(\Pimcore\Model\User $target): \Symfony\Component\HttpFoundation\JsonResponse
    {
        return $this->controller()->reset2FaSecretAction(\Symfony\Component\HttpFoundation\Request::create(
            uri: '/admin/user/reset-2fa-secret',
            method: 'PUT',
            parameters: ['id' => $target->getId()],
        ));
    }

    /**
     * @return array<string, mixed>
     */
    private function storedTwoFactor(\Pimcore\Model\User $user): array
    {
        return json_decode((string) \Pimcore\Db::get()->fetchOne('SELECT twoFactorAuthentication FROM users WHERE id = ?', [$user->getId()]), true, flags: JSON_THROW_ON_ERROR);
    }

    private function controller(): \Pimcore\Bundle\AdminBundle\Controller\Admin\UserController
    {
        $container = \Pimcore::getContainer();
        $class = \Pimcore\Bundle\AdminBundle\Controller\Admin\UserController::class;

        if ($container->has($class)) {
            return $container->get($class);
        }

        $controller = new $class();
        $controller->setContainer($container);
        $controller->setTokenResolver($container->get(\Pimcore\Security\User\TokenStorageUserResolver::class));

        return $controller;
    }

    private function createUser(string $name, bool $admin): \Pimcore\Model\User
    {
        $this->deleteUserByName($name);
        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => $admin,
        ]);
        $user->setPermissions(['users']);
        $user->setTwoFactorAuthentication($this->twoFactor);
        $user->save();

        return $user;
    }
}

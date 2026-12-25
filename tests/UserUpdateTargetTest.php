<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-018')]
final class UserUpdateTargetTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;

    private const ACTOR = 'pd-sec-target-manager';

    private const TARGET = 'pd-sec-target-user';

    private const VICTIM = 'pd-sec-target-admin';

    private const RENAMED = 'pd-sec-target-renamed';

    private int $actor;

    private int $target;

    private int $victim;

    protected function setUp(): void
    {
        $this->victim = $this->createUser(self::VICTIM, true, []);
        $this->target = $this->createUser(self::TARGET, false, []);
        $this->actor = $this->createUser(self::ACTOR, false, ['users']);
        $this->authenticate(\Pimcore\Model\User::getById($this->actor));
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        \Pimcore\Db::get()->executeStatement('DELETE FROM users WHERE id IN (?, ?, ?)', [$this->actor, $this->target, $this->victim]);

        foreach ([self::ACTOR, self::TARGET, self::VICTIM, self::RENAMED] as $name) {
            $this->deleteUserByName($name);
        }
    }

    /**
     * @return array<string, array{list<string>}>
     */
    public static function idKeyProvider(): array
    {
        return [
            'id' => [['id']],
            'id, capitalized' => [['Id']],
            'id inside values' => [['values', 'id']],
            'id inside capitalized values' => [['Values', 'ID']],
            'id two levels deep' => [['values', 'values', 'id']],
        ];
    }

    /**
     * @param list<string> $path
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('idKeyProvider')]
    public function testUpdateOfAUserCannotBeRedirectedToAnAdmin(array $path): void
    {
        $before = $this->stored($this->victim);

        $this->update($this->target, $this->nested($path, $this->victim) + ['name' => self::RENAMED]);

        $this->assertSame($before, $this->stored($this->victim));
        $this->assertSame(self::RENAMED, $this->stored($this->target)['name']);
    }

    /**
     * @return array<string, array{list<string>}>
     */
    public static function typeKeyProvider(): array
    {
        return [
            'type' => [['type']],
            'type, capitalized' => [['Type']],
            'type inside values' => [['values', 'type']],
        ];
    }

    /**
     * @param list<string> $path
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('typeKeyProvider')]
    public function testUpdateCannotTurnAUserIntoARole(array $path): void
    {
        $this->update($this->target, $this->nested($path, 'role') + ['firstname' => 'pd-sec-retyped']);

        $stored = $this->stored($this->target);

        $this->assertSame(['user', 'pd-sec-retyped'], [$stored['type'], $stored['firstname']]);
    }

    /**
     * @return array<string, array{string, int|string}>
     */
    public static function unlistedKeyProvider(): array
    {
        return [
            'password, capitalized' => ['Password', 'random'],
            'last login' => ['lastLogin', 12345],
            'key bindings' => ['keyBindings', '[]'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unlistedKeyProvider')]
    public function testUpdateIgnoresAKeyTheUserFormDoesNotSend(string $key, int|string $value): void
    {
        $this->update($this->target, []);
        $before = $this->stored($this->target);

        $this->update($this->target, [$key => 'random' === $value ? bin2hex(random_bytes(3)) : $value]);

        $this->assertSame($before, $this->stored($this->target));
    }

    public function testUpdateOpensNoFileNamedInItsData(): void
    {
        $source = tempnam(sys_get_temp_dir(), 'pd-sec-image');
        \assert(is_string($source));
        file_put_contents($source, 'pd-sec-image');
        $stored = sprintf('/user-image/user-%s.png', $this->target);
        $storage = \Pimcore\Tool\Storage::get('admin');

        try {
            $this->update($this->target, ['image' => $source]);

            $this->assertFalse($storage->fileExists($stored));
        } finally {
            unlink($source);

            if ($storage->fileExists($stored)) {
                $storage->delete($stored);
            }
        }
    }

    public function testControlUserManagerSetsPermissions(): void
    {
        $this->update($this->target, ['permission_assets' => true, 'permission_documents' => false, 'parentId' => 0]);

        $this->assertSame('assets', $this->stored($this->target)['permissions']);
    }

    public function testControlUserManagerUpdatesAUser(): void
    {
        $this->update($this->target, ['id' => $this->target, 'firstname' => 'Jane', 'email' => 'jane@example.test', 'active' => false]);

        $stored = $this->stored($this->target);

        $this->assertSame(['Jane', 'jane@example.test', 0], [$stored['firstname'], $stored['email'], (int) $stored['active']]);
    }

    public function testControlUserManagerCannotUpdateAnAdmin(): void
    {
        $before = $this->stored($this->victim);

        try {
            $this->update($this->victim, ['firstname' => 'pd-sec-direct']);
            $this->fail('A non-admin user updated an admin.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertSame($before, $this->stored($this->victim));
    }

    /**
     * @param list<string> $path
     *
     * @return array<string, mixed>
     */
    private function nested(array $path, int|string $value): array
    {
        foreach (array_reverse($path) as $key) {
            $value = [$key => $value];
        }

        return $value;
    }

    /**
     * @return array<string, mixed>
     */
    private function stored(int $id): array
    {
        $row = \Pimcore\Db::get()->fetchAssociative('SELECT * FROM users WHERE id = ?', [$id]);
        \assert(is_array($row));

        return $row;
    }

    /**
     * @param array<string, mixed> $values
     */
    private function update(int $id, array $values): void
    {
        $response = $this->controller()->updateAction(
            \Symfony\Component\HttpFoundation\Request::create(
                uri: '/admin/user/update',
                method: 'PUT',
                parameters: ['id' => $id, 'data' => json_encode($values, JSON_THROW_ON_ERROR)],
            ),
            \Pimcore::getContainer()->get('translator'),
        );

        $this->assertSame(['success' => true], json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR));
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

    /**
     * @param list<string> $permissions
     */
    private function createUser(string $name, bool $admin, array $permissions): int
    {
        $this->deleteUserByName($name);
        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => $admin,
        ]);
        $user->setPermissions($permissions);
        $user->save();

        return (int) $user->getId();
    }
}

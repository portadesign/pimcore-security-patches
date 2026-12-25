<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-018')]
final class CurrentUserUpdateTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;

    private const USERNAME = 'pd-sec-profile-user';

    private const VICTIM = 'pd-sec-profile-admin';

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\User $victim;

    protected function setUp(): void
    {
        $this->victim = $this->createUser(self::VICTIM, true);
        $this->user = $this->createUser(self::USERNAME, false);
        $this->authenticate($this->user);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        \Pimcore\Db::get()->executeStatement('DELETE FROM users WHERE id IN (?, ?)', [$this->user->getId(), $this->victim->getId()]);
        $this->deleteUserByName(self::USERNAME);
        $this->deleteUserByName(self::VICTIM);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function protectedFieldProvider(): array
    {
        return [
            'admin flag, capitalized' => [['Admin' => true]],
            'admin flag, upper case' => [['ADMIN' => true]],
            'roles, capitalized' => [['Roles' => [1]]],
            'permissions, capitalized' => [['Permissions' => ['users']]],
            'active, capitalized' => [['Active' => false]],
            'name, capitalized' => [['Name' => 'pd-sec-renamed']],
            'allowed classes' => [['classes' => ['1']]],
            'allowed document types' => [['docTypes' => ['1']]],
            'editable translation languages' => [['websiteTranslationLanguagesEdit' => ['en']]],
            'two factor state' => [['twoFactorAuthentication' => ['required' => false, 'enabled' => false, 'secret' => '']]],
            'parent folder' => [['parentId' => 99]],
            'password hash without the old password' => [['password' => 'pd-sec-hash']],
            'password hash, capitalized' => [['Password' => 'pd-sec-hash']],
        ];
    }

    /**
     * @param array<string, mixed> $values
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('protectedFieldProvider')]
    public function testProfileUpdateLeavesProtectedFieldsUnchanged(array $values): void
    {
        $before = $this->storedUsers();

        $this->update($values);

        $this->assertSame($before, $this->storedUsers());
    }

    public function testProfileUpdateCannotBeRedirectedToAnotherUser(): void
    {
        $before = $this->storedUsers();

        $this->update(['Id' => $this->victim->getId()]);

        $this->assertSame($before, $this->storedUsers());
    }

    public function testControlProfileFieldsAreStored(): void
    {
        $this->update([
            'firstname' => 'Jane',
            'lastname' => 'Roe',
            'email' => 'jane@example.test',
            'language' => 'de',
            'datetimeLocale' => 'cs_CZ',
            'contentLanguages' => ['en', 'de'],
            'welcomescreen' => true,
            'memorizeTabs' => false,
            'allowDirtyClose' => true,
            'closeWarning' => false,
        ]);

        $stored = $this->storedUsers()[$this->user->getId()];

        $this->assertSame(
            ['Jane', 'Roe', 'jane@example.test', 'de', 'en,de', 1, 0, 1, 0, 'cs_CZ'],
            [
                $stored['firstname'], $stored['lastname'], $stored['email'], $stored['language'], $stored['contentLanguages'],
                (int) $stored['welcomescreen'], (int) $stored['memorizeTabs'], (int) $stored['allowDirtyClose'], (int) $stored['closeWarning'],
                $stored['datetimeLocale'],
            ],
        );
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function storedUsers(): array
    {
        return array_column(\Pimcore\Db::get()->fetchAllAssociative('SELECT * FROM users WHERE id IN (?, ?)', [$this->user->getId(), $this->victim->getId()]), null, 'id');
    }

    /**
     * @param array<string, mixed> $values
     */
    private function update(array $values): void
    {
        $request = \Symfony\Component\HttpFoundation\Request::create(
            uri: '/admin/user/update-current-user',
            method: 'PUT',
            parameters: ['id' => $this->user->getId(), 'data' => json_encode($values, JSON_THROW_ON_ERROR)],
        );
        $bag = new \Symfony\Component\HttpFoundation\Session\Attribute\AttributeBag('_pimcore_admin');
        $bag->setName('pimcore_admin');
        $session = new \Symfony\Component\HttpFoundation\Session\Session(new \Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage());
        $session->registerBag($bag);
        $request->setSession($session);
        $controller = $this->controller();

        $response = $controller->updateCurrentUserAction($request, \Symfony\Component\Validator\Validation::createValidator());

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
        $user->setPermissions([]);
        $user->save();

        return $user;
    }
}

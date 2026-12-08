<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait CustomReportFixture
{
    private const REPORT_SCOPE = 'pimcore_custom_reports';

    /**
     * @param array<string, mixed> $parameters
     */
    private function post(array $parameters): \Symfony\Component\HttpFoundation\Request
    {
        $request = new \Symfony\Component\HttpFoundation\Request(request: $parameters);
        $request->setMethod('POST');

        return $request;
    }

    private function controller(): \Pimcore\Bundle\CustomReportsBundle\Controller\Reports\CustomReportController
    {
        $container = \Pimcore::getContainer();

        $controller = new \Pimcore\Bundle\CustomReportsBundle\Controller\Reports\CustomReportController();
        $controller->setContainer($container);
        $controller->setTokenResolver($container->get(\Pimcore\Security\User\TokenStorageUserResolver::class));
        $controller->setPimcoreSerializer($container->get(\Pimcore\Serializer\Serializer::class));

        return $controller;
    }

    /**
     * @param list<string> $userNames
     * @param list<string> $roleNames
     */
    private function storeReport(string $name, \stdClass $dataSource, bool $shareGlobally = false, array $userNames = [], array $roleNames = []): void
    {
        $now = time();

        \Pimcore\Model\Tool\SettingsStore::set(
            $name,
            json_encode([
                'name' => $name,
                'niceName' => 'pd-sec report',
                'dataSourceConfig' => [(array) $dataSource],
                'columnConfiguration' => [
                    ['name' => 'id', 'display' => true, 'export' => true, 'order' => true, 'label' => 'id'],
                    ['name' => 'note', 'display' => true, 'export' => true, 'order' => true, 'label' => 'note'],
                ],
                'shareGlobally' => $shareGlobally,
                'sharedUserNames' => $userNames,
                'sharedRoleNames' => $roleNames,
                'menuShortcut' => false,
                'creationDate' => $now,
                'modificationDate' => $now,
            ], JSON_THROW_ON_ERROR),
            \Pimcore\Model\Tool\SettingsStore::TYPE_STRING,
            self::REPORT_SCOPE,
        );
    }

    private function deleteStoredReports(string $prefix): void
    {
        foreach (\Pimcore\Model\Tool\SettingsStore::getIdsByScope(self::REPORT_SCOPE) as $id) {
            if (str_starts_with($id, $prefix)) {
                \Pimcore\Model\Tool\SettingsStore::delete($id, self::REPORT_SCOPE);
            }
        }
    }

    /**
     * @param list<string> $permissions
     * @param list<int> $roleIds
     */
    private function createUser(string $name, array $permissions, array $roleIds, bool $admin = false): \Pimcore\Model\User
    {
        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => $admin,
        ]);
        $user->setPermissions($permissions);
        $user->setRoles($roleIds);
        $user->save();

        return $user;
    }
}

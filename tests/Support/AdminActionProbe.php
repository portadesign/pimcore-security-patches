<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait AdminActionProbe
{
    /**
     * @template T of object
     *
     * @param class-string<T> $class
     *
     * @return T
     */
    protected function adminController(string $class): object
    {
        $container = \Pimcore::getContainer();
        $controller = $container->get($class);
        \assert($controller instanceof $class);

        return $controller;
    }

    /**
     * @return array{int, array<mixed>}
     */
    protected function respond(\Closure $action): array
    {
        try {
            $response = $action();
        } catch (\Symfony\Component\HttpKernel\Exception\HttpExceptionInterface $exception) {
            return [$exception->getStatusCode(), []];
        }

        \assert($response instanceof \Symfony\Component\HttpFoundation\Response);
        $body = json_decode((string) $response->getContent(), true);

        return [$response->getStatusCode(), is_array($body) ? $body : []];
    }

    protected function statusOf(\Closure $action): int
    {
        return $this->respond($action)[0];
    }

    protected function createBackendUser(string $name, array $permissions): \Pimcore\Model\User
    {
        $this->deleteUserByName($name);

        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $user->setPermissions($permissions);
        $user->save();

        return $user;
    }
}

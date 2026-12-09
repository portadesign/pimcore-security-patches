<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait WebDavRequest
{
    protected function createServer(): \Sabre\DAV\Server
    {
        $container = \Pimcore::getContainer();
        $controller = new \Pimcore\Bundle\AdminBundle\Controller\Admin\Asset\AssetController();
        $controller->setContainer($container);
        $controller->setTokenResolver($container->get(\Pimcore\Security\User\TokenStorageUserResolver::class));
        $controller->setPimcoreSerializer($container->get(\Pimcore\Serializer\Serializer::class));

        if (method_exists($controller, 'createServer')) {
            $server = (new \ReflectionMethod($controller, 'createServer'))->invoke($controller);
            \assert($server instanceof \Sabre\DAV\Server);

            return $server;
        }

        $server = new \Sabre\DAV\Server(new \Pimcore\Model\Asset\WebDAV\Tree(new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById(1))));
        $server->setBaseUri('/admin/asset/webdav/');
        $lockBackend = new \Sabre\DAV\Locks\Backend\PDO(\Pimcore\Db::get()->getWrappedConnection());
        $lockBackend->tableName = 'webdav_locks';
        $server->addPlugin(new \Sabre\DAV\Locks\Plugin($lockBackend));
        $server->addPlugin(new \Pimcore\Model\Asset\WebDAV\MoveGuardPlugin());

        return $server;
    }

    protected function request(string $method, string $path, ?string $destinationPath = null, bool $unexpectedAsServerError = false, ?\Closure $afterDestinationDeleted = null, ?string $body = null, string $overwrite = 'T'): int
    {
        return $this->davResponse($method, $path, $destinationPath, $unexpectedAsServerError, $afterDestinationDeleted, $body, $overwrite)->getStatus();
    }

    protected function davResponse(string $method, string $path, ?string $destinationPath = null, bool $unexpectedAsServerError = false, ?\Closure $afterDestinationDeleted = null, ?string $body = null, string $overwrite = 'T'): \Sabre\HTTP\Response
    {
        $server = $this->createServer();
        if (null !== $afterDestinationDeleted) {
            $server->on('afterUnbind', $afterDestinationDeleted);
        }

        $baseUri = $server->getBaseUri();
        $headers = null === $destinationPath ? [] : [
            'Destination' => $baseUri . ltrim($destinationPath, '/'),
            'Overwrite' => $overwrite,
        ];
        if ('PROPFIND' === $method) {
            $headers['Depth'] = '0';
        }
        if ('LOCK' === $method) {
            $headers['Timeout'] = 'Second-60';
        }

        $request = new \Sabre\HTTP\Request($method, $baseUri . ltrim($path, '/'), $headers);
        $request->setBaseUrl($baseUri);
        if (null !== $body) {
            $request->setBody($body);
        }
        $response = new \Sabre\HTTP\Response();

        try {
            $server->invokeMethod($request, $response, false);
        } catch (\Sabre\DAV\Exception $e) {
            $response->setStatus($e->getHTTPCode());
        } catch (\Throwable $e) {
            if (!$unexpectedAsServerError) {
                self::fail($method . ' threw ' . get_class($e) . ': ' . $e->getMessage());
            }

            $response->setStatus(500);
        }

        return $response;
    }

    protected function lockBody(): string
    {
        return '<?xml version="1.0" encoding="utf-8"?><d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype><d:owner>pd-sec</d:owner></d:lockinfo>';
    }

    protected function deleteWebDavLocks(string $uriPrefix): void
    {
        \Pimcore\Db::get()->executeStatement('DELETE FROM webdav_locks WHERE uri LIKE ?', [\Pimcore\Db\Helper::escapeLike($uriPrefix) . '%']);
    }

    /**
     * @param array<string, bool> $rights
     */
    protected function assetWorkspace(\Pimcore\Model\Asset $asset, array $rights): \Pimcore\Model\User\Workspace\Asset
    {
        $workspace = new \Pimcore\Model\User\Workspace\Asset();
        $workspace->setCid($asset->getId());
        $workspace->setCpath($asset->getRealFullPath());
        foreach ($rights as $right => $granted) {
            $workspace->{'set' . ucfirst($right)}($granted);
        }

        return $workspace;
    }

    protected function pruneDeleteLog(string $pathPrefix): void
    {
        $log = array_filter(
            \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog(),
            static fn (string|int $path): bool => !str_starts_with((string) $path, $pathPrefix),
            ARRAY_FILTER_USE_KEY,
        );
        \Pimcore\Model\Asset\WebDAV\Service::saveDeleteLog($log);

        if ([] === $log) {
            @unlink(\Pimcore\Model\Asset\WebDAV\Service::getDeleteLogFile());
        }
    }
}

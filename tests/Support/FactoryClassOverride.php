<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait FactoryClassOverride
{
    /**
     * @var array{0: array<int, mixed>, 1: array<string, mixed>}|null
     */
    private ?array $originalFactoryState = null;

    private function overrideModelClass(string $source, string $target): void
    {
        $factory = \Pimcore::getContainer()->get('pimcore.model.factory');
        $loaders = new \ReflectionProperty(\Pimcore\Loader\ImplementationLoader\ImplementationLoader::class, 'loaders');
        $cache = new \ReflectionProperty(\Pimcore\Loader\ImplementationLoader\ImplementationLoader::class, 'loaderCache');
        $this->originalFactoryState ??= [$loaders->getValue($factory), $cache->getValue($factory)];

        $factory->addLoader(new \Pimcore\Loader\ImplementationLoader\ClassMapLoader([$source => $target]));
        $cache->setValue($factory, []);
    }

    private function restoreModelClassOverrides(): void
    {
        if (null === $this->originalFactoryState) {
            return;
        }

        $factory = \Pimcore::getContainer()->get('pimcore.model.factory');
        (new \ReflectionProperty(\Pimcore\Loader\ImplementationLoader\ImplementationLoader::class, 'loaders'))->setValue($factory, $this->originalFactoryState[0]);
        (new \ReflectionProperty(\Pimcore\Loader\ImplementationLoader\ImplementationLoader::class, 'loaderCache'))->setValue($factory, $this->originalFactoryState[1]);
        $this->originalFactoryState = null;
    }
}

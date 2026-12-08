<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait DetachedMessageBus
{
    private ?\Symfony\Component\Messenger\MessageBusInterface $originalDecoratedBus = null;

    protected function detachCoreMessageBus(): void
    {
        $bus = \Pimcore::getContainer()->get('messenger.bus.pimcore-core');
        \assert($bus instanceof \Symfony\Component\Messenger\TraceableMessageBus);

        $property = new \ReflectionProperty($bus, 'decoratedBus');
        $this->originalDecoratedBus ??= $property->getValue($bus);
        $property->setValue($bus, new \Symfony\Component\Messenger\MessageBus());
    }

    protected function reattachCoreMessageBus(): void
    {
        if (null === $this->originalDecoratedBus) {
            return;
        }

        $bus = \Pimcore::getContainer()->get('messenger.bus.pimcore-core');
        (new \ReflectionProperty($bus, 'decoratedBus'))->setValue($bus, $this->originalDecoratedBus);
        $this->originalDecoratedBus = null;
    }
}

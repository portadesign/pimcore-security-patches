<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait ReleasesProfilerData
{
    protected function releaseProfilerData(): void
    {
        $container = \Pimcore::getContainer();

        if ($container->has('profiler')) {
            $container->get('profiler')->reset();
        }

        gc_collect_cycles();
    }
}

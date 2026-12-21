<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait DataHubGraphqlProbe
{
    /**
     * @return array<string, mixed>
     */
    protected function probe(string $scenario): array
    {
        $process = proc_open(
            [PHP_BINARY, '-d', 'display_errors=stderr', __DIR__ . '/data-hub-graphql-probe.php', PIMCORE_PROJECT_ROOT . '/vendor/autoload.php', $scenario],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        $this->assertIsResource($process, 'Cannot start the PHP subprocess.');

        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);

        $this->assertSame(0, $exitCode, sprintf('%s failed: %s', $scenario, trim($stderr)));

        return json_decode($stdout, true, flags: JSON_THROW_ON_ERROR);
    }
}

<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait OtphpSubprocess
{
    /**
     * @param list<int|string|null> $arguments
     *
     * @return array<string, mixed>
     */
    protected function callOnProvisionedOtp(string $uri, string $method, array $arguments): array
    {
        $process = proc_open(
            [
                PHP_BINARY,
                '-d',
                'memory_limit=64M',
                '-d',
                'display_errors=stderr',
                __DIR__ . '/otphp-call.php',
                PIMCORE_PROJECT_ROOT . '/vendor/autoload.php',
                $uri,
                $method,
                json_encode($arguments, JSON_THROW_ON_ERROR),
            ],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        $this->assertIsResource($process, 'Cannot start the PHP subprocess.');

        $output = (string) stream_get_contents($pipes[1]);
        $errors = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);

        $this->assertSame(
            1,
            preg_match('/\nOUTCOME:(.+)\n$/', $output, $matches),
            sprintf('%s(%s) ended without an outcome: %s', $method, implode(', ', array_map('strval', $arguments)), trim($output . $errors)),
        );

        return json_decode($matches[1], true, 4, JSON_THROW_ON_ERROR);
    }
}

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

        foreach ([1, 2] as $descriptor) {
            stream_set_blocking($pipes[$descriptor], false);
        }

        $buffers = [1 => '', 2 => ''];
        $open = [1 => $pipes[1], 2 => $pipes[2]];
        $exitCode = -1;
        $deadline = microtime(true) + 30.0;

        while (true) {
            $status = proc_get_status($process);
            if (!$status['running'] && -1 === $exitCode) {
                $exitCode = $status['exitcode'];
            }

            if ([] === $open && !$status['running']) {
                break;
            }

            if (microtime(true) >= $deadline) {
                proc_terminate($process, 9);
                foreach ($open as $pipe) {
                    fclose($pipe);
                }
                proc_close($process);

                $this->fail(sprintf('%s(%s) did not finish within 30 seconds.', $method, implode(', ', array_map('strval', $arguments))));
            }

            if ([] === $open) {
                usleep(10000);

                continue;
            }

            $read = $open;
            $write = null;
            $except = null;
            if (false === stream_select($read, $write, $except, 0, 200000)) {
                continue;
            }

            foreach ($read as $pipe) {
                $descriptor = array_search($pipe, $open, true);
                $buffers[$descriptor] .= (string) fread($pipe, 8192);

                if (feof($pipe)) {
                    fclose($pipe);
                    unset($open[$descriptor]);
                }
            }
        }

        proc_close($process);
        $output = $buffers[1];
        $errors = $buffers[2];

        $this->assertSame(
            1,
            preg_match('/\nOUTCOME:(.+)\n$/', $output, $matches),
            sprintf('%s(%s) ended with exit code %d without an outcome: %s', $method, implode(', ', array_map('strval', $arguments)), $exitCode, trim($output . $errors)),
        );

        $this->assertSame(
            0,
            $exitCode,
            sprintf('%s(%s) printed an outcome but exited with code %d: %s', $method, implode(', ', array_map('strval', $arguments)), $exitCode, trim($errors)),
        );

        return json_decode($matches[1], true, 4, JSON_THROW_ON_ERROR);
    }
}

<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait HttpCanary
{
    private ?\Symfony\Component\Process\Process $canary = null;

    private string $canaryLog = '';

    /**
     * @var array<string, string|false>
     */
    private array $proxyEnvironmentBefore = [];

    protected function startHttpCanary(): void
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        \assert(false !== $probe);
        $address = (string) stream_socket_get_name($probe, remote: false);
        $port = (int) substr($address, (int) strrpos($address, ':') + 1);
        fclose($probe);

        $this->canaryLog = (string) tempnam(sys_get_temp_dir(), 'canary');
        $this->canary = new \Symfony\Component\Process\Process([PHP_BINARY, __DIR__ . '/HttpCanaryServer.php', (string) $port, $this->canaryLog]);
        $this->canary->start();

        for ($attempt = 0; $attempt < 100; ++$attempt) {
            $connection = @stream_socket_client('tcp://127.0.0.1:' . $port, timeout: 1);

            if (false !== $connection) {
                fclose($connection);

                break;
            }

            usleep(50000);
        }

        file_put_contents($this->canaryLog, '');

        foreach (['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'NO_PROXY', 'no_proxy'] as $name) {
            $this->proxyEnvironmentBefore[$name] = getenv($name);
        }

        $proxy = 'http://127.0.0.1:' . $port;

        foreach (['HTTP_PROXY', 'HTTPS_PROXY'] as $name) {
            $_SERVER[$name] = $proxy;
            putenv($name . '=' . $proxy);
        }

        foreach (['http_proxy', 'https_proxy', 'NO_PROXY', 'no_proxy'] as $name) {
            unset($_SERVER[$name]);
            putenv($name);
        }
    }

    protected function stopHttpCanary(): void
    {
        $this->canary?->stop(timeout: 0);
        $this->canary = null;

        foreach ($this->proxyEnvironmentBefore as $name => $value) {
            unset($_SERVER[$name]);
            putenv(false === $value ? $name : $name . '=' . $value);
        }

        $this->proxyEnvironmentBefore = [];

        if ('' !== $this->canaryLog) {
            @unlink($this->canaryLog);
            $this->canaryLog = '';
        }
    }

    /**
     * @return list<string>
     */
    protected function canaryRequests(): array
    {
        $lines = file($this->canaryLog, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        return false === $lines ? [] : $lines;
    }
}

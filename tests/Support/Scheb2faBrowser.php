<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait Scheb2faBrowser
{
    /** @var list<Scheb2faKernel> */
    private array $kernels = [];

    protected function setUp(): void
    {
        if (!class_exists(\Scheb\TwoFactorBundle\SchebTwoFactorBundle::class) || !class_exists(\Symfony\Bundle\FrameworkBundle\KernelBrowser::class)) {
            self::markTestSkipped('scheb/2fa-bundle with symfony/framework-bundle and symfony/browser-kit is not installed.');
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->kernels as $kernel) {
            $kernel->shutdown();
            $kernel->removeRunDir();
        }

        $this->kernels = [];
    }

    /**
     * @param array<string, mixed> $security
     * @param array<string, string> $providers
     */
    private function browser(array $security, array $providers = ['fixed' => '424242']): Scheb2faSession
    {
        $kernel = new Scheb2faKernel(security: $security, providers: $providers);
        $this->kernels[] = $kernel;
        $client = new \Symfony\Bundle\FrameworkBundle\KernelBrowser(kernel: $kernel);
        $client->followRedirects(followRedirects: false);

        return new Scheb2faSession(client: $client, password: $kernel->password);
    }

    private static function assertTwoFactorStillPending(\Symfony\Component\HttpFoundation\Response $response): void
    {
        self::assertSame(302, $response->getStatusCode(), (string) $response->getContent());
        self::assertSame('http://localhost/main/2fa', $response->headers->get('Location'));
    }

    private static function assertServedTo(\Symfony\Component\HttpFoundation\Response $response, string $content = Scheb2faKernel::USER): void
    {
        self::assertSame(200, $response->getStatusCode(), (string) $response->getContent());
        self::assertSame($content, $response->getContent());
    }
}

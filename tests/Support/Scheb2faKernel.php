<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class Scheb2faKernel extends \Symfony\Component\HttpKernel\Kernel
{
    use \Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;

    public const USER = 'alice';

    public const AREAS = ['main', 'shop', 'api'];

    public readonly string $password;

    private readonly string $runId;

    private readonly string $secret;

    /**
     * @param array<string, mixed> $security
     * @param array<string, string> $providers
     */
    public function __construct(private readonly array $security, private readonly array $providers)
    {
        $this->runId = bin2hex(string: random_bytes(length: 6));
        $this->password = bin2hex(string: random_bytes(length: 8));
        $this->secret = bin2hex(string: random_bytes(length: 16));

        parent::__construct(environment: 't' . $this->runId, debug: false);
    }

    /**
     * @param array<string, mixed> $twoFactor
     *
     * @return array<string, mixed>
     */
    public static function firewall(string $area, bool $authenticatorManager, ?array $twoFactor, string $context = 'shared', bool $formLogin = true): array
    {
        $firewall = ['pattern' => '^/' . $area . '/', 'provider' => 'users', 'context' => $context];

        if ($authenticatorManager) {
            $firewall['lazy'] = true;
        } else {
            $firewall['anonymous'] = true;
        }

        if ($formLogin) {
            $firewall['form_login'] = [
                'login_path' => '/' . $area . '/login',
                'check_path' => '/' . $area . '/login_check',
                'default_target_path' => '/' . $area . '/home',
            ];
        }

        if (null !== $twoFactor) {
            $firewall['two_factor'] = $twoFactor + [
                'auth_form_path' => '/' . $area . '/2fa',
                'check_path' => '/' . $area . '/2fa_check',
                'default_target_path' => '/' . $area . '/home',
            ];
        }

        return $firewall;
    }

    /**
     * @return iterable<\Symfony\Component\HttpKernel\Bundle\BundleInterface>
     */
    public function registerBundles(): iterable
    {
        yield new \Symfony\Bundle\FrameworkBundle\FrameworkBundle();
        yield new \Symfony\Bundle\SecurityBundle\SecurityBundle();
        yield new \Symfony\Bundle\TwigBundle\TwigBundle();
        yield new \Scheb\TwoFactorBundle\SchebTwoFactorBundle();
    }

    public function getProjectDir(): string
    {
        return $this->getRunDir();
    }

    public function getCacheDir(): string
    {
        return $this->getRunDir() . '/cache';
    }

    public function getLogDir(): string
    {
        return $this->getRunDir() . '/log';
    }

    public function getRunDir(): string
    {
        return sys_get_temp_dir() . '/pd-scheb2fa/' . $this->runId;
    }

    public function removeRunDir(): void
    {
        (new \Symfony\Component\Filesystem\Filesystem())->remove(files: $this->getRunDir());
    }

    protected function configureContainer(\Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator $container): void
    {
        $container->extension(namespace: 'framework', config: [
            'secret' => $this->secret,
            'test' => true,
            'http_method_override' => false,
            'router' => ['utf8' => true],
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
            'cache' => ['app' => 'cache.adapter.filesystem'],
        ]);
        $container->extension(namespace: 'twig', config: ['default_path' => '%kernel.project_dir%']);
        $container->extension(namespace: 'scheb_two_factor', config: [
            'security_tokens' => [
                \Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken::class,
                \Symfony\Component\Security\Http\Authenticator\Token\PostAuthenticationToken::class,
            ],
        ]);
        $container->extension(namespace: 'security', config: $this->security + [
            'password_hashers' => [\Symfony\Component\Security\Core\User\InMemoryUser::class => 'plaintext'],
            'providers' => ['users' => ['memory' => ['users' => [self::USER => ['password' => $this->password, 'roles' => ['ROLE_USER']]]]]],
        ]);

        $services = $container->services();
        $services->set(Scheb2faController::class)->public()->autowire()->tag(name: 'controller.service_arguments');

        foreach ($this->providers as $alias => $code) {
            $services->set('pd_test.two_factor_provider.' . $alias, Scheb2faFixedCodeProvider::class)
                ->args([$code])
                ->tag(name: 'scheb_two_factor.provider', attributes: ['alias' => $alias]);
        }
    }

    protected function configureRoutes(\Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator $routes): void
    {
        foreach (self::AREAS as $area) {
            $routes->add($area . '_login', '/' . $area . '/login')->controller([Scheb2faController::class, 'loginForm']);
            $routes->add($area . '_login_check', '/' . $area . '/login_check')->controller([Scheb2faController::class, 'unreachable']);
            $routes->add($area . '_2fa', '/' . $area . '/2fa')->controller('scheb_two_factor.form_controller::form');
            $routes->add($area . '_2fa_check', '/' . $area . '/2fa_check')->controller([Scheb2faController::class, 'unreachable']);
            $routes->add($area . '_home', '/' . $area . '/home')->controller([Scheb2faController::class, 'whoami']);
            $routes->add($area . '_whoami', '/' . $area . '/whoami')->controller([Scheb2faController::class, 'whoami']);
            $routes->add($area . '_authenticated', '/' . $area . '/authenticated')->controller([Scheb2faController::class, 'whoami']);
            $routes->add($area . '_expression', '/' . $area . '/expression')->controller([Scheb2faController::class, 'whoami']);
            $routes->add($area . '_is_granted', '/' . $area . '/is-granted')->controller([Scheb2faController::class, 'isAuthenticated']);
        }
    }
}

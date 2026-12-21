<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class Scheb2faFixedCodeProvider implements \Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorProviderInterface
{
    public function __construct(private readonly string $code)
    {
    }

    public function beginAuthentication(\Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface $context): bool
    {
        return true;
    }

    public function prepareAuthentication($user): void
    {
    }

    public function validateAuthenticationCode($user, string $authenticationCode): bool
    {
        return hash_equals(known_string: $this->code, user_string: $authenticationCode);
    }

    public function getFormRenderer(): \Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorFormRendererInterface
    {
        return new Scheb2faFormRenderer();
    }
}

<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class Scheb2faFormRenderer implements \Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorFormRendererInterface
{
    public const FORM = 'two-factor form';

    public function renderForm(\Symfony\Component\HttpFoundation\Request $request, array $templateVars): \Symfony\Component\HttpFoundation\Response
    {
        $error = $templateVars['authenticationError'] ?? null;

        return new \Symfony\Component\HttpFoundation\Response(content: self::FORM . (is_string($error) ? ': ' . $error : ''));
    }
}

<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class Scheb2faController
{
    public const ANONYMOUS = 'anonymous';

    public const LOGIN_FORM = 'login form';

    public function __construct(private readonly \Symfony\Component\Security\Core\Security $security)
    {
    }

    public function whoami(): \Symfony\Component\HttpFoundation\Response
    {
        return new \Symfony\Component\HttpFoundation\Response(content: $this->security->getUser()?->getUserIdentifier() ?? self::ANONYMOUS);
    }

    public function isAuthenticated(): \Symfony\Component\HttpFoundation\Response
    {
        return new \Symfony\Component\HttpFoundation\Response(content: $this->security->isGranted(attributes: 'IS_AUTHENTICATED') ? 'granted' : 'denied');
    }

    public function loginForm(): \Symfony\Component\HttpFoundation\Response
    {
        return new \Symfony\Component\HttpFoundation\Response(content: self::LOGIN_FORM);
    }

    public function unreachable(): \Symfony\Component\HttpFoundation\Response
    {
        throw new \LogicException('A firewall path was routed to the controller.');
    }
}

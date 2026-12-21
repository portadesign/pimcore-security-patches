<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class Scheb2faSession
{
    public function __construct(private readonly \Symfony\Bundle\FrameworkBundle\KernelBrowser $client, private readonly string $password)
    {
    }

    public function logIn(string $area): \Symfony\Component\HttpFoundation\Response
    {
        $this->client->request(method: 'POST', uri: '/' . $area . '/login_check', parameters: ['_username' => Scheb2faKernel::USER, '_password' => $this->password]);

        return $this->client->getResponse();
    }

    public function logInWithWrongPassword(string $area): \Symfony\Component\HttpFoundation\Response
    {
        $this->client->request(method: 'POST', uri: '/' . $area . '/login_check', parameters: ['_username' => Scheb2faKernel::USER, '_password' => strrev(string: $this->password) . 'x']);

        return $this->client->getResponse();
    }

    public function logInAndOpenTwoFactorForm(string $area): \Symfony\Component\HttpFoundation\Response
    {
        $this->logIn(area: $area);

        return $this->get(path: '/' . $area . '/2fa');
    }

    public function submitCode(string $area, string $code): \Symfony\Component\HttpFoundation\Response
    {
        $this->client->request(method: 'POST', uri: '/' . $area . '/2fa_check', parameters: ['_auth_code' => $code]);

        return $this->client->getResponse();
    }

    public function get(string $path): \Symfony\Component\HttpFoundation\Response
    {
        $this->client->request(method: 'GET', uri: $path);

        return $this->client->getResponse();
    }

    public function post(string $path): \Symfony\Component\HttpFoundation\Response
    {
        $this->client->request(method: 'POST', uri: $path);

        return $this->client->getResponse();
    }
}

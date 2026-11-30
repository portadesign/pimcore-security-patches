<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('CVE-2025-45769')]
final class PhpJwtGoogleClientsTest extends \PHPUnit\Framework\TestCase
{
    private const CLIENT_EMAIL = 'robot@example.iam.gserviceaccount.com';

    private const AUDIENCE = 'client-id.apps.googleusercontent.com';

    /**
     * @var list<string>
     */
    private array $files = [];

    protected function setUp(): void
    {
        if (!class_exists(\Firebase\JWT\JWT::class)) {
            self::markTestSkipped('firebase/php-jwt is not installed.');
        }

        \Firebase\JWT\JWT::$timestamp = null;
    }

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            @unlink($file);
        }
    }

    public function testControlServiceAccountAssertionIsSignedWithA2048BitKey(): void
    {
        self::requireClass(class: \Google\Auth\Credentials\ServiceAccountCredentials::class, package: 'google/auth');

        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 2048);
        $credentials = new \Google\Auth\Credentials\ServiceAccountCredentials('https://www.googleapis.com/auth/analytics.readonly', self::serviceAccount(key: $key));
        $body = '';

        $token = $credentials->fetchAuthToken(static function (\Psr\Http\Message\RequestInterface $request) use (&$body): \Psr\Http\Message\ResponseInterface {
            $body = (string) $request->getBody();

            return new \GuzzleHttp\Psr7\Response(200, ['Content-Type' => 'application/json'], '{"access_token":"issued","expires_in":3600,"token_type":"Bearer"}');
        });

        parse_str($body, $form);
        $this->assertSame('issued', $token['access_token']);
        $this->assertIsString($form['assertion'] ?? null);

        $claims = \Firebase\JWT\JWT::decode($form['assertion'], new \Firebase\JWT\Key(\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicPem(key: $key), 'RS256'));

        $this->assertSame(self::CLIENT_EMAIL, $claims->iss);
        $this->assertSame('https://www.googleapis.com/auth/analytics.readonly', $claims->scope);
    }

    public function testControlSelfSignedServiceAccountTokenIsSignedWithA2048BitKey(): void
    {
        self::requireClass(class: \Google\Auth\Credentials\ServiceAccountJwtAccessCredentials::class, package: 'google/auth');

        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 2048);
        $credentials = new \Google\Auth\Credentials\ServiceAccountJwtAccessCredentials(self::serviceAccount(key: $key), 'https://www.googleapis.com/auth/analytics.readonly');

        $token = $credentials->fetchAuthToken();

        $this->assertIsArray($token);

        $claims = \Firebase\JWT\JWT::decode($token['access_token'], new \Firebase\JWT\Key(\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicPem(key: $key), 'RS256'));

        $this->assertSame(self::CLIENT_EMAIL, $claims->iss);
        $this->assertSame(self::CLIENT_EMAIL, $claims->sub);
    }

    public function testServiceAccountWithA1024BitKeyIsRefused(): void
    {
        self::requireClass(class: \Google\Auth\Credentials\ServiceAccountJwtAccessCredentials::class, package: 'google/auth');

        $credentials = new \Google\Auth\Credentials\ServiceAccountJwtAccessCredentials(self::serviceAccount(key: \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 1024)), 'https://www.googleapis.com/auth/analytics.readonly');

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('RS256 key must be at least 2048 bits long.');

        $credentials->fetchAuthToken();
    }

    public function testControlGoogleAuthVerifiesAnIdTokenAgainstA2048BitCertificate(): void
    {
        self::requireClass(class: \Google\Auth\AccessToken::class, package: 'google/auth');
        self::requireClass(class: \phpseclib3\Crypt\RSA::class, package: 'phpseclib/phpseclib');

        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 2048);

        $payload = (new \Google\Auth\AccessToken(self::unreachableHandler()))->verify(self::idToken(key: $key), [
            'certsLocation' => $this->certificateFile(key: $key),
            'audience' => self::AUDIENCE,
            'throwException' => true,
        ]);

        $this->assertIsArray($payload);
        $this->assertSame('https://accounts.google.com', $payload['iss']);
        $this->assertSame('1234567890', $payload['sub']);
    }

    public function testGoogleAuthRefusesAnIdTokenVerifiedByA1024BitCertificate(): void
    {
        self::requireClass(class: \Google\Auth\AccessToken::class, package: 'google/auth');
        self::requireClass(class: \phpseclib3\Crypt\RSA::class, package: 'phpseclib/phpseclib');

        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 1024);
        $verifier = new \Google\Auth\AccessToken(self::unreachableHandler());

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('RS256 key must be at least 2048 bits long.');

        $verifier->verify(self::idToken(key: $key), [
            'certsLocation' => $this->certificateFile(key: $key),
            'audience' => self::AUDIENCE,
        ]);
    }

    public function testControlApiClientVerifiesAnIdTokenAgainstA2048BitCertificate(): void
    {
        self::requireClass(class: \Google\AccessToken\Verify::class, package: 'google/apiclient');

        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 2048);

        $payload = self::apiClientVerifier(key: $key)->verifyIdToken(self::idToken(key: $key), self::AUDIENCE);

        $this->assertIsArray($payload);
        $this->assertSame('https://accounts.google.com', $payload['iss']);
        $this->assertSame('1234567890', $payload['sub']);
    }

    public function testControlApiClientRejectsAnIdTokenSignedByAnotherKey(): void
    {
        self::requireClass(class: \Google\AccessToken\Verify::class, package: 'google/apiclient');

        $verifier = self::apiClientVerifier(key: \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 2048));

        $this->assertFalse($verifier->verifyIdToken(self::idToken(key: \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 3072)), self::AUDIENCE));
    }

    public function testApiClientRefusesAnIdTokenVerifiedByA1024BitCertificate(): void
    {
        self::requireClass(class: \Google\AccessToken\Verify::class, package: 'google/apiclient');

        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 1024);

        $this->assertFalse(self::apiClientVerifier(key: $key)->verifyIdToken(self::idToken(key: $key), self::AUDIENCE));
    }

    private static function requireClass(string $class, string $package): void
    {
        if (!class_exists($class)) {
            self::markTestSkipped($package . ' is not installed.');
        }
    }

    /**
     * @return array<string, string>
     */
    private static function serviceAccount(\OpenSSLAsymmetricKey $key): array
    {
        return [
            'type' => 'service_account',
            'project_id' => 'example',
            'private_key_id' => 'signing',
            'private_key' => \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::privatePem(key: $key),
            'client_email' => self::CLIENT_EMAIL,
            'client_id' => '1234567890',
        ];
    }

    private static function idToken(\OpenSSLAsymmetricKey $key): string
    {
        return \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsaToken(header: ['typ' => 'JWT', 'alg' => 'RS256', 'kid' => 'signon'], payload: [
            'iss' => 'https://accounts.google.com',
            'aud' => self::AUDIENCE,
            'sub' => '1234567890',
            'iat' => time() - 60,
            'exp' => time() + 600,
        ], key: $key, digest: 'sha256');
    }

    private static function certificates(\OpenSSLAsymmetricKey $key): string
    {
        return json_encode(value: ['keys' => [\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsaJwk(key: $key, keyId: 'signon', algorithm: 'RS256')]], flags: JSON_THROW_ON_ERROR);
    }

    private function certificateFile(\OpenSSLAsymmetricKey $key): string
    {
        $file = (string) tempnam(directory: sys_get_temp_dir(), prefix: 'pd-jwt-certs-');
        file_put_contents(filename: $file, data: self::certificates(key: $key));
        $this->files[] = $file;

        return $file;
    }

    private static function unreachableHandler(): \Closure
    {
        return static function (): never {
            throw new \LogicException(message: 'The test must not send an HTTP request.');
        };
    }

    private static function apiClientVerifier(\OpenSSLAsymmetricKey $key): \Google\AccessToken\Verify
    {
        $handler = new \GuzzleHttp\Handler\MockHandler([
            new \GuzzleHttp\Psr7\Response(200, ['Content-Type' => 'application/json'], self::certificates(key: $key)),
        ]);

        return new \Google\AccessToken\Verify(new \GuzzleHttp\Client(['handler' => \GuzzleHttp\HandlerStack::create($handler)]));
    }
}

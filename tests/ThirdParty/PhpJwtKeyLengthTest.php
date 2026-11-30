<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('CVE-2025-45769')]
final class PhpJwtKeyLengthTest extends \PHPUnit\Framework\TestCase
{
    private const CLAIMS = ['iss' => 'joe', 'sub' => 'key length'];

    private const RFC7515_KEY = 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';

    private const RFC7515_TOKEN = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    protected function setUp(): void
    {
        if (!class_exists(\Firebase\JWT\JWT::class)) {
            self::markTestSkipped('firebase/php-jwt is not installed.');
        }

        \Firebase\JWT\JWT::$timestamp = null;
    }

    protected function tearDown(): void
    {
        if (class_exists(\Firebase\JWT\JWT::class)) {
            \Firebase\JWT\JWT::$timestamp = null;
        }
    }

    /**
     * @return array<string, array{string, string, int, string}>
     */
    public static function shortHmacKeyProvider(): array
    {
        return [
            'HS256, one byte below the digest' => ['HS256', 'sha256', 31, 'HS256 key must be at least 32 bytes long.'],
            'HS256, one byte' => ['HS256', 'sha256', 1, 'HS256 key must be at least 32 bytes long.'],
            'HS384, one byte below the digest' => ['HS384', 'sha384', 47, 'HS384 key must be at least 48 bytes long.'],
            'HS384, a key long enough for HS256' => ['HS384', 'sha384', 32, 'HS384 key must be at least 48 bytes long.'],
            'HS512, one byte below the digest' => ['HS512', 'sha512', 63, 'HS512 key must be at least 64 bytes long.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('shortHmacKeyProvider')]
    public function testEncodeRefusesAnHmacKeyShorterThanTheDigest(string $algorithm, string $digest, int $length, string $message): void
    {
        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage($message);

        \Firebase\JWT\JWT::encode(self::CLAIMS, str_repeat('k', $length), $algorithm);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('shortHmacKeyProvider')]
    public function testDecodeRefusesAnHmacKeyShorterThanTheDigest(string $algorithm, string $digest, int $length, string $message): void
    {
        $secret = str_repeat('k', $length);
        $token = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::hmacToken(header: ['typ' => 'JWT', 'alg' => $algorithm], payload: self::CLAIMS, secret: $secret, digest: $digest);

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage($message);

        \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key($secret, $algorithm));
    }

    public function testDecodeRefusesAShortHmacKeyTakenFromAJwkSet(): void
    {
        $secret = random_bytes(31);
        $token = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::hmacToken(header: ['typ' => 'JWT', 'alg' => 'HS256', 'kid' => 'short'], payload: self::CLAIMS, secret: $secret, digest: 'sha256');
        $keys = \Firebase\JWT\JWK::parseKeySet(['keys' => [\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::octJwk(secret: $secret, keyId: 'short', algorithm: 'HS256')]]);

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('HS256 key must be at least 32 bytes long.');

        \Firebase\JWT\JWT::decode($token, $keys);
    }

    public function testSignRefusesAShortHmacKey(): void
    {
        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('HS256 key must be at least 32 bytes long.');

        \Firebase\JWT\JWT::sign('header.payload', str_repeat('k', 31), 'HS256');
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function acceptedHmacKeyProvider(): array
    {
        return [
            'HS256, digest length' => ['HS256', 32],
            'HS384, digest length' => ['HS384', 48],
            'HS512, digest length' => ['HS512', 64],
            'HS256, longer than the digest' => ['HS256', 96],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('acceptedHmacKeyProvider')]
    public function testControlHmacKeyOfTheDigestLengthRoundTrips(string $algorithm, int $length): void
    {
        $secret = random_bytes($length);
        $token = \Firebase\JWT\JWT::encode(self::CLAIMS, $secret, $algorithm);

        $this->assertSame(self::CLAIMS, (array) \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key($secret, $algorithm)));
    }

    public function testControlRfc7515ExampleTokenDecodesWithItsKey(): void
    {
        \Firebase\JWT\JWT::$timestamp = 1300819379;

        $payload = \Firebase\JWT\JWT::decode(self::RFC7515_TOKEN, new \Firebase\JWT\Key(\Firebase\JWT\JWT::urlsafeB64Decode(self::RFC7515_KEY), 'HS256'));

        $this->assertSame(['iss' => 'joe', 'exp' => 1300819380, 'http://example.com/is_root' => true], (array) $payload);
    }

    public function testControlHmacTokenWithAForeignSignatureIsStillRejected(): void
    {
        $token = \Firebase\JWT\JWT::encode(self::CLAIMS, str_repeat('a', 32), 'HS256');

        $this->expectException(\Firebase\JWT\SignatureInvalidException::class);

        \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key(str_repeat('b', 32), 'HS256'));
    }

    /**
     * @return array<string, array{string, int, string}>
     */
    public static function shortRsaKeyProvider(): array
    {
        return [
            'RS256, 1024 bits' => ['RS256', 1024, 'RS256 key must be at least 2048 bits long.'],
            'RS256, one bit below the minimum' => ['RS256', 2047, 'RS256 key must be at least 2048 bits long.'],
            'RS384, 1024 bits' => ['RS384', 1024, 'RS384 key must be at least 2048 bits long.'],
            'RS512, 1024 bits' => ['RS512', 1024, 'RS512 key must be at least 2048 bits long.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('shortRsaKeyProvider')]
    public function testEncodeRefusesAnRsaKeyObjectBelow2048Bits(string $algorithm, int $bits, string $message): void
    {
        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage($message);

        \Firebase\JWT\JWT::encode(self::CLAIMS, \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: $bits), $algorithm);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('shortRsaKeyProvider')]
    public function testEncodeRefusesAnRsaPemKeyBelow2048Bits(string $algorithm, int $bits, string $message): void
    {
        $pem = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::privatePem(key: \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: $bits));

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage($message);

        \Firebase\JWT\JWT::encode(self::CLAIMS, $pem, $algorithm);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rsaVerificationKeyFormProvider(): array
    {
        return [
            'public key PEM' => ['pem'],
            'public key object' => ['object'],
            'certificate object' => ['certificate'],
            'certificate PEM' => ['certificate pem'],
            'JWK set' => ['jwk'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rsaVerificationKeyFormProvider')]
    public function testDecodeRefusesAnRsaKeyBelow2048Bits(string $form): void
    {
        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 1024);
        $token = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsaToken(header: ['typ' => 'JWT', 'alg' => 'RS256', 'kid' => 'weak'], payload: self::CLAIMS, key: $key, digest: 'sha256');
        $verificationKey = self::rsaVerificationKey(key: $key, form: $form);

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('RS256 key must be at least 2048 bits long.');

        \Firebase\JWT\JWT::decode($token, $verificationKey);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rsaVerificationKeyFormProvider')]
    public function testControlRsa2048KeyRoundTrips(string $form): void
    {
        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: 2048);
        $token = \Firebase\JWT\JWT::encode(self::CLAIMS, $key, 'RS256', 'weak');

        $this->assertSame(self::CLAIMS, (array) \Firebase\JWT\JWT::decode($token, self::rsaVerificationKey(key: $key, form: $form)));
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function acceptedRsaKeyProvider(): array
    {
        return [
            'RS256, 2048 bits' => ['RS256', 2048],
            'RS384, 2048 bits' => ['RS384', 2048],
            'RS512, 2048 bits' => ['RS512', 2048],
            'RS256, 3072 bits' => ['RS256', 3072],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('acceptedRsaKeyProvider')]
    public function testControlRsaPemKeyOfAtLeast2048BitsRoundTrips(string $algorithm, int $bits): void
    {
        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsa(bits: $bits);
        $token = \Firebase\JWT\JWT::encode(self::CLAIMS, \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::privatePem(key: $key), $algorithm);

        $this->assertSame(self::CLAIMS, (array) \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key(\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicPem(key: $key), $algorithm)));
    }

    /**
     * @return array<string, array{string, string, string, int, string}>
     */
    public static function shortEcKeyProvider(): array
    {
        return [
            'ES256, 112 bit curve' => ['ES256', 'secp112r1', 'sha256', 256, 'ES256 key must be at least 256 bits long.'],
            'ES256, 192 bit curve' => ['ES256', 'prime192v1', 'sha256', 256, 'ES256 key must be at least 256 bits long.'],
            'ES256, 224 bit curve' => ['ES256', 'secp224r1', 'sha256', 256, 'ES256 key must be at least 256 bits long.'],
            'ES256K, 224 bit curve' => ['ES256K', 'secp224k1', 'sha256', 256, 'ES256K key must be at least 256 bits long.'],
            'ES384, 256 bit curve' => ['ES384', 'prime256v1', 'sha384', 384, 'ES384 key must be at least 384 bits long.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('shortEcKeyProvider')]
    public function testEncodeRefusesAnEcKeySmallerThanTheAlgorithmCurve(string $algorithm, string $curve, string $digest, int $size, string $message): void
    {
        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage($message);

        \Firebase\JWT\JWT::encode(self::CLAIMS, \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::ec(curve: $curve), $algorithm);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('shortEcKeyProvider')]
    public function testDecodeRefusesAnEcKeySmallerThanTheAlgorithmCurve(string $algorithm, string $curve, string $digest, int $size, string $message): void
    {
        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::ec(curve: $curve);
        $token = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::ecToken(header: ['typ' => 'JWT', 'alg' => $algorithm], payload: self::CLAIMS, key: $key, digest: $digest, size: $size);

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage($message);

        \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key(\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicPem(key: $key), $algorithm));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function acceptedEcKeyProvider(): array
    {
        return [
            'ES256 on P-256' => ['ES256', 'prime256v1'],
            'ES256K on secp256k1' => ['ES256K', 'secp256k1'],
            'ES384 on P-384' => ['ES384', 'secp384r1'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('acceptedEcKeyProvider')]
    public function testControlEcKeyOnTheAlgorithmCurveRoundTrips(string $algorithm, string $curve): void
    {
        $key = \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::ec(curve: $curve);
        $token = \Firebase\JWT\JWT::encode(self::CLAIMS, $key, $algorithm);

        $this->assertSame(self::CLAIMS, (array) \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key(\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicPem(key: $key), $algorithm)));
    }

    public function testControlEdDsaKeyRoundTrips(): void
    {
        if (!function_exists('sodium_crypto_sign_keypair')) {
            self::markTestSkipped('ext-sodium is not loaded.');
        }

        $pair = sodium_crypto_sign_keypair();
        $token = \Firebase\JWT\JWT::encode(self::CLAIMS, base64_encode(sodium_crypto_sign_secretkey($pair)), 'EdDSA');

        $this->assertSame(self::CLAIMS, (array) \Firebase\JWT\JWT::decode($token, new \Firebase\JWT\Key(base64_encode(sodium_crypto_sign_publickey($pair)), 'EdDSA')));
    }

    public function testControlUnreadableRsaKeyKeepsTheLibraryError(): void
    {
        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('OpenSSL unable to validate key');

        \Firebase\JWT\JWT::encode(self::CLAIMS, 'not a key', 'RS256');
    }

    /**
     * @return \Firebase\JWT\Key|array<string, \Firebase\JWT\Key>
     */
    private static function rsaVerificationKey(\OpenSSLAsymmetricKey $key, string $form): \Firebase\JWT\Key|array
    {
        if ('jwk' === $form) {
            return \Firebase\JWT\JWK::parseKeySet(['keys' => [\Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::rsaJwk(key: $key, keyId: 'weak', algorithm: 'RS256')]]);
        }

        $certificate = str_starts_with($form, 'certificate') ? \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::certificate(key: $key) : null;
        $certificatePem = '';

        if (null !== $certificate) {
            openssl_x509_export(certificate: $certificate, output: $certificatePem);
        }

        return new \Firebase\JWT\Key(match ($form) {
            'pem' => \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicPem(key: $key),
            'object' => \Portadesign\PimcoreSecurityPatches\Tests\Support\PhpJwtKeys::publicKey(key: $key),
            'certificate' => $certificate,
            'certificate pem' => $certificatePem,
            default => throw new \LogicException(message: 'Unknown key form ' . $form),
        }, 'RS256');
    }
}

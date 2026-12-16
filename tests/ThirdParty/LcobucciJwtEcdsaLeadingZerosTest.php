<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-g3gx-p6xp-9gxq')]
final class LcobucciJwtEcdsaLeadingZerosTest extends \PHPUnit\Framework\TestCase
{
    private const CURVES = [
        'ES256' => ['signer' => \Lcobucci\JWT\Signer\Ecdsa\Sha256::class, 'curve' => 'prime256v1', 'half' => 32],
        'ES384' => ['signer' => \Lcobucci\JWT\Signer\Ecdsa\Sha384::class, 'curve' => 'secp384r1', 'half' => 48],
        'ES512' => ['signer' => \Lcobucci\JWT\Signer\Ecdsa\Sha512::class, 'curve' => 'secp521r1', 'half' => 66],
    ];

    /** @var array<string, \Lcobucci\JWT\Signer\Key\InMemory> */
    private static array $keys = [];

    protected function setUp(): void
    {
        if (!class_exists(\Lcobucci\JWT\Signer\Ecdsa\MultibyteStringConverter::class)) {
            self::markTestSkipped('lcobucci/jwt is not installed.');
        }
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function leadingZeroSignatureProvider(): array
    {
        return [
            'ES256, R = 1 and S = 1' => ['ES256', self::integer(half: 32, value: "\x01") . self::integer(half: 32, value: "\x01")],
            'ES384, R = 1 and S = 1' => ['ES384', self::integer(half: 48, value: "\x01") . self::integer(half: 48, value: "\x01")],
            'ES512, R = 1 and S = 1' => ['ES512', self::integer(half: 66, value: "\x01") . self::integer(half: 66, value: "\x01")],
            'ES256, R with 17 leading zero bytes, S full' => ['ES256', self::integer(half: 32, value: str_repeat("\x11", 15)) . str_repeat("\x22", 32)],
            'ES256, R full, S with 31 leading zero bytes' => ['ES256', str_repeat("\x22", 32) . self::integer(half: 32, value: "\x7f")],
            'ES512, R with 51 leading zero bytes, S full' => ['ES512', self::integer(half: 66, value: str_repeat("\x33", 15)) . "\x01" . str_repeat("\x22", 65)],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('leadingZeroSignatureProvider')]
    public function testVerifyReturnsFalseForACorrectlySizedSignatureWithLeadingZeros(string $algorithm, string $signature): void
    {
        self::assertFalse(self::signer($algorithm)->verify($signature, 'eyJhbGciOiJFUzI1NiJ9.e30', self::key($algorithm)));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('leadingZeroSignatureProvider')]
    public function testValidatorRejectsATokenCarryingTheSignature(string $algorithm, string $signature): void
    {
        $encoder = new \Lcobucci\JWT\Encoding\JoseEncoder();
        $genuine = self::signedToken(algorithm: $algorithm);
        [$header, $payload] = explode('.', $genuine->toString());
        $forged = (new \Lcobucci\JWT\Token\Parser($encoder))->parse($header . '.' . $payload . '.' . $encoder->base64UrlEncode($signature));

        self::assertFalse((new \Lcobucci\JWT\Validation\Validator())->validate(
            $forged,
            new \Lcobucci\JWT\Validation\Constraint\SignedWith(self::signer($algorithm), self::key($algorithm)),
        ));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function algorithmProvider(): array
    {
        return ['ES256' => ['ES256'], 'ES384' => ['ES384'], 'ES512' => ['ES512']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('algorithmProvider')]
    public function testControlAGenuineSignatureStillVerifies(string $algorithm): void
    {
        $token = self::signedToken(algorithm: $algorithm);

        self::assertTrue((new \Lcobucci\JWT\Validation\Validator())->validate(
            $token,
            new \Lcobucci\JWT\Validation\Constraint\SignedWith(self::signer($algorithm), self::key($algorithm)),
        ));
    }

    public function testControlSixteenLeadingZeroBytesWereAlreadyRejected(): void
    {
        $signature = self::integer(half: 32, value: str_repeat("\x11", 16)) . self::integer(half: 32, value: str_repeat("\x11", 16));

        self::assertFalse(self::signer('ES256')->verify($signature, 'eyJhbGciOiJFUzI1NiJ9.e30', self::key('ES256')));
    }

    private static function integer(int $half, string $value): string
    {
        return str_repeat("\0", $half - strlen($value)) . $value;
    }

    private static function signer(string $algorithm): \Lcobucci\JWT\Signer\Ecdsa
    {
        $class = self::CURVES[$algorithm]['signer'];

        return new $class();
    }

    private static function signedToken(string $algorithm): \Lcobucci\JWT\Token\Plain
    {
        $builder = new \Lcobucci\JWT\Token\Builder(new \Lcobucci\JWT\Encoding\JoseEncoder(), \Lcobucci\JWT\Encoding\ChainedFormatter::default());

        return $builder->issuedBy('https://issuer.example')->relatedTo('leading zeros')->getToken(self::signer($algorithm), self::privateKey($algorithm));
    }

    private static function key(string $algorithm): \Lcobucci\JWT\Signer\Key\InMemory
    {
        self::privateKey($algorithm);

        return self::$keys[$algorithm . '-public'];
    }

    private static function privateKey(string $algorithm): \Lcobucci\JWT\Signer\Key\InMemory
    {
        if (!isset(self::$keys[$algorithm])) {
            $pair = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => self::CURVES[$algorithm]['curve']]);
            self::assertNotFalse($pair, 'OpenSSL cannot create a ' . self::CURVES[$algorithm]['curve'] . ' key.');
            self::assertTrue(openssl_pkey_export($pair, $private));
            $details = openssl_pkey_get_details($pair);
            self::assertIsArray($details);
            self::$keys[$algorithm] = \Lcobucci\JWT\Signer\Key\InMemory::plainText(self::pem(value: $private));
            self::$keys[$algorithm . '-public'] = \Lcobucci\JWT\Signer\Key\InMemory::plainText(self::pem(value: $details['key'] ?? null));
        }

        return self::$keys[$algorithm];
    }

    /**
     * @return non-empty-string
     */
    private static function pem(mixed $value): string
    {
        if (!is_string($value) || $value === '') {
            self::fail('OpenSSL returned no PEM key.');
        }

        return $value;
    }
}

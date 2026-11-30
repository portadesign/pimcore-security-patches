<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class PhpJwtKeys
{
    /**
     * @var array<string, \OpenSSLAsymmetricKey>
     */
    private static array $keys = [];

    public static function rsa(int $bits): \OpenSSLAsymmetricKey
    {
        return self::$keys['rsa' . $bits] ??= self::generate(options: [
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ]);
    }

    public static function ec(string $curve): \OpenSSLAsymmetricKey
    {
        return self::$keys['ec' . $curve] ??= self::generate(options: [
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $curve,
        ]);
    }

    public static function privatePem(\OpenSSLAsymmetricKey $key): string
    {
        $pem = '';

        if (!openssl_pkey_export(key: $key, output: $pem)) {
            throw new \RuntimeException(message: 'OpenSSL could not export the private key.');
        }

        return $pem;
    }

    public static function publicPem(\OpenSSLAsymmetricKey $key): string
    {
        return self::details(key: $key)['key'];
    }

    public static function publicKey(\OpenSSLAsymmetricKey $key): \OpenSSLAsymmetricKey
    {
        $public = openssl_pkey_get_public(public_key: self::publicPem(key: $key));

        if (false === $public) {
            throw new \RuntimeException(message: 'OpenSSL could not load the public key.');
        }

        return $public;
    }

    public static function certificate(\OpenSSLAsymmetricKey $key): \OpenSSLCertificate
    {
        $request = openssl_csr_new(distinguished_names: ['commonName' => 'php-jwt key length test'], private_key: $key, options: ['digest_alg' => 'sha256']);

        if (!$request instanceof \OpenSSLCertificateSigningRequest) {
            throw new \RuntimeException(message: 'OpenSSL could not create the certificate request.');
        }

        $certificate = openssl_csr_sign(csr: $request, ca_certificate: null, private_key: $key, days: 1, options: ['digest_alg' => 'sha256']);

        if (false === $certificate) {
            throw new \RuntimeException(message: 'OpenSSL could not sign the certificate.');
        }

        return $certificate;
    }

    /**
     * @return array{kty: string, kid: string, alg: string, use: string, n: string, e: string}
     */
    public static function rsaJwk(\OpenSSLAsymmetricKey $key, string $keyId, string $algorithm): array
    {
        $rsa = self::details(key: $key)['rsa'];

        return [
            'kty' => 'RSA',
            'kid' => $keyId,
            'alg' => $algorithm,
            'use' => 'sig',
            'n' => self::base64Url(value: $rsa['n']),
            'e' => self::base64Url(value: $rsa['e']),
        ];
    }

    /**
     * @return array{kty: string, kid: string, alg: string, k: string}
     */
    public static function octJwk(string $secret, string $keyId, string $algorithm): array
    {
        return [
            'kty' => 'oct',
            'kid' => $keyId,
            'alg' => $algorithm,
            'k' => self::base64Url(value: $secret),
        ];
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
     */
    public static function hmacToken(array $header, array $payload, string $secret, string $digest): string
    {
        $input = self::base64Url(value: json_encode(value: $header, flags: JSON_THROW_ON_ERROR)) . '.' . self::base64Url(value: json_encode(value: $payload, flags: JSON_THROW_ON_ERROR));

        return $input . '.' . self::base64Url(value: hash_hmac(algo: $digest, data: $input, key: $secret, binary: true));
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
     */
    public static function rsaToken(array $header, array $payload, \OpenSSLAsymmetricKey $key, string $digest): string
    {
        $input = self::base64Url(value: json_encode(value: $header, flags: JSON_THROW_ON_ERROR)) . '.' . self::base64Url(value: json_encode(value: $payload, flags: JSON_THROW_ON_ERROR));
        $signature = '';

        if (!openssl_sign(data: $input, signature: $signature, private_key: $key, algorithm: $digest)) {
            throw new \RuntimeException(message: 'OpenSSL could not sign the token.');
        }

        return $input . '.' . self::base64Url(value: $signature);
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
     */
    public static function ecToken(array $header, array $payload, \OpenSSLAsymmetricKey $key, string $digest, int $size): string
    {
        $input = self::base64Url(value: json_encode(value: $header, flags: JSON_THROW_ON_ERROR)) . '.' . self::base64Url(value: json_encode(value: $payload, flags: JSON_THROW_ON_ERROR));
        $der = '';

        if (!openssl_sign(data: $input, signature: $der, private_key: $key, algorithm: $digest)) {
            throw new \RuntimeException(message: 'OpenSSL could not sign the token.');
        }

        $offset = (ord($der[1]) & 0x80) ? 2 + (ord($der[1]) & 0x7f) : 2;
        $signature = '';

        foreach ([0, 1] as $ignored) {
            $length = ord($der[$offset + 1]);
            $integer = ltrim(string: substr(string: $der, offset: $offset + 2, length: $length), characters: "\x00");
            $signature .= str_pad(string: $integer, length: intdiv($size, 8), pad_string: "\x00", pad_type: STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return $input . '.' . self::base64Url(value: $signature);
    }

    public static function base64Url(string $value): string
    {
        return rtrim(string: strtr(base64_encode(string: $value), '+/', '-_'), characters: '=');
    }

    /**
     * @param array<string, int|string> $options
     */
    private static function generate(array $options): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new(options: $options);

        if (false === $key) {
            throw new \RuntimeException(message: 'OpenSSL could not generate a key: ' . json_encode(value: $options));
        }

        return $key;
    }

    /**
     * @return array{bits: int, key: string, type: int, rsa: array{n: string, e: string}}
     */
    private static function details(\OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details(key: $key);

        if (false === $details) {
            throw new \RuntimeException(message: 'OpenSSL could not read the key details.');
        }

        return $details + ['rsa' => ['n' => '', 'e' => '']];
    }
}

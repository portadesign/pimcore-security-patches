<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-2jx3-65f3-xr8r')]
final class OtphpProvisioningUriParametersTest extends \PHPUnit\Framework\TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';

    private const TWO_FACTOR_URI = 'otpauth://totp/My%20Corp%3Aalice%40example.com?image=https%3A%2F%2Fexample.com%2Fotp.png&issuer=My%20Corp&secret=JBSWY3DPEHPK3PXP';

    /**
     * @return array<string, array{string, string}>
     */
    public static function hostileUriProvider(): array
    {
        return [
            'parameters array replaces the parameter store' => [
                'otpauth://totp/Alice?secret=' . self::SECRET . '&parameters[foo]=bar',
                'Not a valid OTP provisioning URI',
            ],
            'parameters scalar replaces the parameter store' => [
                'otpauth://totp/Alice?secret=' . self::SECRET . '&parameters=x',
                'Parameter "parameters" is reserved.',
            ],
            'issuer flag set to a non-boolean' => [
                'otpauth://totp/Corp:Alice?secret=' . self::SECRET . '&issuer_included_as_parameter=notabool',
                'Parameter "issuer_included_as_parameter" is reserved.',
            ],
            'label overridden from the query' => [
                'otpauth://totp/Alice?secret=' . self::SECRET . '&label=Mallory',
                'Not a valid OTP provisioning URI',
            ],
            'secret as array' => [
                'otpauth://totp/Alice?secret[]=' . self::SECRET,
                'Not a valid OTP provisioning URI',
            ],
            'algorithm as array' => [
                'otpauth://totp/Alice?secret=' . self::SECRET . '&algorithm[]=sha1',
                'Not a valid OTP provisioning URI',
            ],
            'custom parameter as array' => [
                'otpauth://hotp/Alice?secret=' . self::SECRET . '&image[]=a',
                'Not a valid OTP provisioning URI',
            ],
            'numeric query key' => [
                'otpauth://totp/Alice?secret=' . self::SECRET . '&123=abc',
                'Not a valid OTP provisioning URI',
            ],
            'numeric query key zero' => [
                'otpauth://totp/Alice?secret=' . self::SECRET . '&0=abc',
                'Not a valid OTP provisioning URI',
            ],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hostileUriProvider')]
    public function testHostileProvisioningUriIsRejectedWithTheDocumentedException(string $uri, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        \OTPHP\Factory::loadFromProvisioningUri($uri);
    }

    /**
     * @return array<string, array{string, mixed}>
     */
    public static function internalPropertyProvider(): array
    {
        return [
            'parameter store' => ['parameters', ['digits' => 0]],
            'issuer flag' => ['issuer_included_as_parameter', 'notabool'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('internalPropertyProvider')]
    public function testSetParameterDoesNotWriteInternalProperties(string $name, mixed $value): void
    {
        $otp = \OTPHP\TOTP::create(self::SECRET);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Parameter "' . $name . '" is reserved.');

        $otp->setParameter($name, $value);
    }

    public function testControlTwoFactorFlowBuildsTheProvisioningUri(): void
    {
        $otp = \OTPHP\TOTP::create(self::SECRET, 30, 'sha1', 6);
        $otp->setLabel('alice@example.com');
        $otp->setIssuer('My Corp');
        $otp->setParameter('image', 'https://example.com/otp.png');

        $this->assertSame(self::TWO_FACTOR_URI, $otp->getProvisioningUri());
    }

    public function testControlFactoryKeepsLabelIssuerAndCustomParameter(): void
    {
        $otp = \OTPHP\Factory::loadFromProvisioningUri(self::TWO_FACTOR_URI);

        $this->assertSame(
            [
                'label' => 'alice@example.com',
                'issuer' => 'My Corp',
                'issuerIncludedAsParameter' => true,
                'image' => 'https://example.com/otp.png',
                'uri' => self::TWO_FACTOR_URI,
            ],
            [
                'label' => $otp->getLabel(),
                'issuer' => $otp->getIssuer(),
                'issuerIncludedAsParameter' => $otp->isIssuerIncludedAsParameter(),
                'image' => $otp->getParameter('image'),
                'uri' => $otp->getProvisioningUri(),
            ],
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function colonProvider(): array
    {
        return [
            'label' => ['label', 'Label must not contain a colon.'],
            'issuer' => ['issuer', 'Issuer must not contain a colon.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('colonProvider')]
    public function testControlLabelAndIssuerStayValidated(string $parameter, string $message): void
    {
        $otp = \OTPHP\TOTP::create(self::SECRET);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $otp->setParameter($parameter, 'My Corp:alice');
    }
}

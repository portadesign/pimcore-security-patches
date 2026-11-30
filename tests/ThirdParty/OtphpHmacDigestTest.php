<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-009')]
final class OtphpHmacDigestTest extends \PHPUnit\Framework\TestCase
{
    public function testDigestWithoutHmacSupportFromProvisioningUriIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The "crc32" digest is not supported.');

        \OTPHP\Factory::loadFromProvisioningUri('otpauth://totp/Alice?secret=JBSWY3DPEHPK3PXP&algorithm=CRC32');
    }

    public function testDigestNameWithAPercentSignIsRejectedWithTheDocumentedException(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The "%3a" digest is not supported.');

        \OTPHP\Factory::loadFromProvisioningUri('otpauth://totp/Alice?secret=JBSWY3DPEHPK3PXP&algorithm=%253A');
    }

    public function testControlSha256GeneratesTheRfc6238Value(): void
    {
        $secret = \ParagonIE\ConstantTime\Base32::encodeUpper('12345678901234567890123456789012');
        $otp = \OTPHP\Factory::loadFromProvisioningUri('otpauth://totp/Alice?secret=' . rtrim($secret, '=') . '&algorithm=SHA256&digits=8');

        $this->assertSame('46119246', $otp->at(59));
    }
}

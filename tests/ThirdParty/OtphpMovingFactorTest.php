<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-009')]
final class OtphpMovingFactorTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\OtphpSubprocess;

    private const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    private const REJECTED = ['thrown' => \InvalidArgumentException::class, 'message' => 'The input must be at least 0.'];

    public function testTimestampBeforeAnEpochFromUriIsRejectedWithTheDocumentedException(): void
    {
        $this->assertSame(self::REJECTED, $this->callOnProvisionedOtp(
            uri: 'otpauth://totp/Alice?secret=' . self::SECRET . '&epoch=2000',
            method: 'at',
            arguments: [1000],
        ));
    }

    public function testNegativeCounterIsRejectedWithTheDocumentedException(): void
    {
        $this->assertSame(self::REJECTED, $this->callOnProvisionedOtp(
            uri: 'otpauth://hotp/Alice?secret=' . self::SECRET,
            method: 'at',
            arguments: [-1],
        ));
    }

    /**
     * @return array<string, array{list<int|string|null>}>
     */
    public static function verifyBeforeTheEpochProvider(): array
    {
        return [
            'without a window' => [['000000', 1000]],
            'with a window' => [['000000', 1000, 1]],
        ];
    }

    /**
     * @param list<int|string|null> $arguments
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('verifyBeforeTheEpochProvider')]
    public function testVerifyingATimestampBeforeTheEpochReturnsFalse(array $arguments): void
    {
        $this->assertSame(['returned' => false], $this->callOnProvisionedOtp(
            uri: 'otpauth://totp/Alice?secret=' . self::SECRET . '&epoch=2000',
            method: 'verify',
            arguments: $arguments,
        ));
    }

    public function testControlCodeAtExactlyTheEpochIsAccepted(): void
    {
        $otp = \OTPHP\Factory::loadFromProvisioningUri('otpauth://totp/Alice?secret=' . self::SECRET . '&epoch=2000');

        $this->assertTrue($otp->verify('755224', 2000));
    }

    public function testWindowSlotBeforeTheEpochIsSkipped(): void
    {
        $this->assertSame(['returned' => false], $this->callOnProvisionedOtp(
            uri: 'otpauth://totp/Alice?secret=' . self::SECRET . '&epoch=30',
            method: 'verify',
            arguments: ['000000', 40, 1],
        ));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function hugePeriodProvider(): array
    {
        return [
            'previous slot is negative' => ['3000000000'],
            'next slot exceeds the integer range' => ['9223372036854775807'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hugePeriodProvider')]
    public function testWrongCodeWithAWindowAndAHugePeriodFromUriIsRejected(string $period): void
    {
        $this->assertSame(['returned' => false], $this->callOnProvisionedOtp(
            uri: 'otpauth://totp/Alice?secret=' . self::SECRET . '&period=' . $period,
            method: 'verify',
            arguments: ['000000', 1700000000, 1],
        ));
    }

    public function testControlWindowSlotAtTheEpochIsAccepted(): void
    {
        $otp = \OTPHP\Factory::loadFromProvisioningUri('otpauth://totp/Alice?secret=' . self::SECRET . '&epoch=30');

        $this->assertTrue($otp->verify('755224', 60, 1));
    }

    /**
     * @return array<string, array{int, ?int, bool}>
     */
    public static function rfc6238WindowProvider(): array
    {
        return [
            'same slot without a window' => [59, null, true],
            'same slot with a window' => [59, 1, true],
            'previous slot inside the window' => [89, 1, true],
            'next slot inside the window' => [29, 1, true],
            'previous slot outside the window' => [119, 1, false],
            'next slot outside the window' => [29, 0, false],
            'second previous slot inside a negative window' => [119, -2, true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rfc6238WindowProvider')]
    public function testControlRfc6238CodeIsVerifiedInsideTheWindowOnly(int $timestamp, ?int $window, bool $expected): void
    {
        $otp = \OTPHP\TOTP::create(self::SECRET, 30, 'sha1', 8);

        $this->assertSame($expected, $otp->verify('94287082', $timestamp, $window));
    }
}

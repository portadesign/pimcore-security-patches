<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-g7m4-839x-ch6v')]
final class OtphpDigitsBoundTest extends \PHPUnit\Framework\TestCase
{
    private const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    /**
     * @return array<string, array{string, string}>
     */
    public static function rejectedDigitsProvider(): array
    {
        return [
            'modulo operand overflows to zero' => ['50', 'Digits must be at most 10.'],
            'first value above the bound' => ['11', 'Digits must be at most 10.'],
            'value beyond the integer range' => ['99999999999999999999', 'Digits must be at most 10.'],
            'exponent notation' => ['1e2', 'Digits must be an integer.'],
            'non-numeric value that casts to zero' => ['abc', 'Digits must be an integer.'],
            'zero' => ['0', 'Digits must be at least 1.'],
            'zeros only' => ['00', 'Digits must be at least 1.'],
            'trailing newline' => ['6%0A', 'Digits must be an integer.'],
            'empty value' => ['', 'Digits must be an integer.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedDigitsProvider')]
    public function testDigitsFromProvisioningUriAreBounded(string $digits, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        \OTPHP\Factory::loadFromProvisioningUri('otpauth://totp/Alice?secret=' . self::SECRET . '&digits=' . $digits);
    }

    /**
     * @return array<string, array{int, string}>
     */
    public static function rejectedCreateDigitsProvider(): array
    {
        return [
            'above the bound' => [11, 'Digits must be at most 10.'],
            'zero' => [0, 'Digits must be at least 1.'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedCreateDigitsProvider')]
    public function testDigitsPassedToCreateAreBounded(int $digits, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        \OTPHP\HOTP::create(self::SECRET, 0, 'sha1', $digits);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function acceptedDigitsProvider(): array
    {
        return [
            'six digits' => ['6', '162583'],
            'eight digits' => ['8', '82162583'],
            'ten digits, the full truncated value' => ['10', '0082162583'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('acceptedDigitsProvider')]
    public function testControlDigitsWithinTheBoundGenerateTheRfc4226Value(string $digits, string $expected): void
    {
        $otp = \OTPHP\Factory::loadFromProvisioningUri('otpauth://hotp/Alice?secret=' . self::SECRET . '&digits=' . $digits);

        $this->assertSame($expected, $otp->at(7));
    }
}

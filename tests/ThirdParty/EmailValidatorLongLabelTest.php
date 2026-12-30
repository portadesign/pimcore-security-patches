<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-8fc8-4g95-gg3h')]
final class EmailValidatorLongLabelTest extends \PHPUnit\Framework\TestCase
{
    private const RATIO_LIMIT = 8.0;

    protected function setUp(): void
    {
        if (!class_exists(\Egulias\EmailValidator\EmailValidator::class)) {
            self::markTestSkipped('egulias/email-validator is not installed.');
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function entryProvider(): array
    {
        return [
            'RFCValidation' => ['rfc'],
            'symfony/mime Address' => ['mime'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('entryProvider')]
    public function testLabelOfCombiningMarksIsHandledInLinearTime(string $entry): void
    {
        if ('mime' === $entry && !class_exists(\Symfony\Component\Mime\Address::class)) {
            self::markTestSkipped('symfony/mime is not installed.');
        }

        $n = 15000;
        $small = self::fastest(entry: $entry, address: self::combiningMarks(n: $n));
        $large = self::fastest(entry: $entry, address: self::combiningMarks(n: 4 * $n));
        $ratio = $large / max($small, 1e-6);

        self::assertLessThan(self::RATIO_LIMIT, $ratio, sprintf('%s: %.3f s for n = %d, %.3f s for 4n (ratio %.1f)', $entry, $small, $n, $large, $ratio));
    }

    private static function combiningMarks(int $n): string
    {
        return 'a@x' . str_repeat("\u{0301}", $n) . str_repeat("\u{0316}", $n) . '.com';
    }

    private static function fastest(string $entry, string $address): float
    {
        $fastest = INF;
        $spent = 0.0;
        for ($run = 0; $run < 3 && $spent < 4.0; $run++) {
            $start = hrtime(as_number: true);
            self::validate(entry: $entry, address: $address);
            $elapsed = (hrtime(as_number: true) - $start) / 1e9;
            $fastest = min($fastest, $elapsed);
            $spent += $elapsed;
        }

        return $fastest;
    }

    private static function validate(string $entry, string $address): void
    {
        if ('rfc' === $entry) {
            @(new \Egulias\EmailValidator\EmailValidator())->isValid($address, new \Egulias\EmailValidator\Validation\RFCValidation());

            return;
        }

        try {
            @new \Symfony\Component\Mime\Address($address);
        } catch (\Symfony\Component\Mime\Exception\RfcComplianceException) {
        }
    }
}

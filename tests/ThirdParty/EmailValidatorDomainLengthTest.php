<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-8fc8-4g95-gg3h')]
final class EmailValidatorDomainLengthTest extends \PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        if (!class_exists(\Egulias\EmailValidator\EmailValidator::class)) {
            self::markTestSkipped('egulias/email-validator is not installed.');
        }
    }

    public function testLabelOfCombiningMarksIsRefusedAsATooLongDomainWithoutAWarning(): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();
        $messages = [];
        set_error_handler(callback: static function (int $level, string $message) use (&$messages): bool {
            $messages[] = $message;

            return true;
        });

        try {
            $valid = $validator->isValid('a@x' . str_repeat("\u{0301}", 2000) . str_repeat("\u{0316}", 2000) . '.com', new \Egulias\EmailValidator\Validation\RFCValidation());
        } finally {
            restore_error_handler();
        }

        self::assertFalse($valid);
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\DomainTooLong::class, $validator->getError()?->reason());
        self::assertSame([], $messages);
    }

    public function testLongInternationalLabelWithinTheDomainLimitRaisesNoWarning(): void
    {
        $label = implode('', array_map(static fn (int $i): string => mb_chr(0x4E00 + ($i * 6653) % 20900, 'UTF-8'), range(0, 82)));
        $messages = [];
        set_error_handler(callback: static function (int $level, string $message) use (&$messages): bool {
            $messages[] = $message;

            return true;
        });

        try {
            $valid = (new \Egulias\EmailValidator\EmailValidator())->isValid('a@' . $label . '.cz', new \Egulias\EmailValidator\Validation\RFCValidation());
        } finally {
            restore_error_handler();
        }

        self::assertSame([], $messages);
        self::assertTrue($valid);
    }

    public function testControlDomainOf253OctetsStaysValid(): void
    {
        self::assertTrue((new \Egulias\EmailValidator\EmailValidator())->isValid(self::address(lastLabel: 3), new \Egulias\EmailValidator\Validation\RFCValidation()));
    }

    public function testControlDomainOf254OctetsIsTooLong(): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid(self::address(lastLabel: 4), new \Egulias\EmailValidator\Validation\RFCValidation()));
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\DomainTooLong::class, $validator->getError()?->reason());
    }

    public function testControlInternationalDomainStaysValid(): void
    {
        self::assertTrue((new \Egulias\EmailValidator\EmailValidator())->isValid('a@bücher.example', new \Egulias\EmailValidator\Validation\RFCValidation()));
    }

    public function testControlInternationalLabelLongerThan63OctetsEncodedIsStillRefusedAsALabel(): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid('a@' . str_repeat('ü', 60) . '.example', new \Egulias\EmailValidator\Validation\RFCValidation()));
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\LabelTooLong::class, $validator->getError()?->reason());
    }

    private static function address(int $lastLabel): string
    {
        return 'a@' . str_repeat(str_repeat('a', 49) . '.', 5) . str_repeat('b', $lastLabel);
    }
}

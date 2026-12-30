<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-9h5m-6mj8-8r36')]
final class EmailValidatorDomainLiteralTailTest extends \PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        if (!class_exists(\Egulias\EmailValidator\EmailValidator::class)) {
            self::markTestSkipped('egulias/email-validator is not installed.');
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function tailProvider(): array
    {
        return [
            'line break and an SMTP command' => [">\r\nRCPT TO:<second@example.test>"],
            'markup' => ['<script>alert(1)</script>'],
            'comma and a second address' => [',second@example.test'],
            'one letter' => ['x'],
            'space' => [' '],
            'comment' => ['(comment)'],
            'NUL byte' => ["\0"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('tailProvider')]
    public function testRfcValidationRefusesBytesAfterTheLiteral(string $tail): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid('user@[127.0.0.1]' . $tail, new \Egulias\EmailValidator\Validation\RFCValidation()));
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\ExpectingATEXT::class, $validator->getError()?->reason());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('tailProvider')]
    public function testMessageIdValidationRefusesBytesAfterTheLiteral(string $tail): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid('user@[127.0.0.1]' . $tail, new \Egulias\EmailValidator\Validation\MessageIDValidation()));
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\ExpectingATEXT::class, $validator->getError()?->reason());
    }

    /**
     * @return array<string, array{string, class-string}>
     */
    public static function literalEndProvider(): array
    {
        return [
            'dot alone' => ['a@[.]', \Egulias\EmailValidator\Result\Reason\DotAtEnd::class],
            'trailing hyphen' => ['a@[127.0.0.1-]', \Egulias\EmailValidator\Result\Reason\DomainHyphened::class],
        ];
    }

    /**
     * @param class-string $reason
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('literalEndProvider')]
    public function testControlLiteralEndingInADotOrAHyphenStaysRefused(string $address, string $reason): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid($address, new \Egulias\EmailValidator\Validation\RFCValidation()));
        self::assertInstanceOf($reason, $validator->getError()?->reason());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function controlProvider(): array
    {
        return [
            'IPv4 literal' => ['user@[127.0.0.1]'],
            'IPv6 literal' => ['user@[IPv6:2001:db8::1]'],
            'domain name' => ['user@example.test'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('controlProvider')]
    public function testControlAddressWithoutATailStaysValid(string $address): void
    {
        self::assertTrue((new \Egulias\EmailValidator\EmailValidator())->isValid($address, new \Egulias\EmailValidator\Validation\RFCValidation()));
    }
}

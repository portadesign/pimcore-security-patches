<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-gqww-hx7q-rvqm')]
final class EmailValidatorUnfoldedLineBreakTest extends \PHPUnit\Framework\TestCase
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
    public static function unfoldedProvider(): array
    {
        return [
            'quoted local part' => ["\"a\r\nRCPT TO:<second@example.test>\"@example.test"],
            'quoted local part, break first' => ["\"\r\nb\"@example.test"],
            'comment in the local part' => ["a(c\r\nd)@example.test"],
            'comment before the local part' => ["(c\r\nd)a@example.test"],
            'comment in the domain' => ["a@(c\r\nd)example.test"],
            'domain literal' => ["a@[127.0.0.1\r\nX]"],
            'comment with a lone CR' => ["a(c\rd)@example.test"],
            'comment with a lone LF' => ["a(c\nd)@example.test"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unfoldedProvider')]
    public function testRfcValidationRefusesAnUnfoldedLineBreak(string $address): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid($address, new \Egulias\EmailValidator\Validation\RFCValidation()));
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\CRLFX2::class, $validator->getError()?->reason());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function messageIdProvider(): array
    {
        return [
            'quoted left part' => ["\"a\r\nRCPT TO:<second@example.test>\"@example.test"],
            'domain literal' => ["a@[127.0.0.1\r\nX]"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('messageIdProvider')]
    public function testMessageIdValidationRefusesAnUnfoldedLineBreak(string $address): void
    {
        $validator = new \Egulias\EmailValidator\EmailValidator();

        self::assertFalse($validator->isValid($address, new \Egulias\EmailValidator\Validation\MessageIDValidation()));
        self::assertInstanceOf(\Egulias\EmailValidator\Result\Reason\CRLFX2::class, $validator->getError()?->reason());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function foldedProvider(): array
    {
        return [
            'folded break in a quoted local part' => ["\"a\r\n b\"@example.test"],
            'folded break in a comment' => ["a(c\r\n d)@example.test"],
            'folded break in a domain literal' => ["a@[127.0.0.1\r\n X]"],
            'tab-folded break in a comment' => ["a(c\r\n\td)@example.test"],
            'tab-folded break in a domain literal' => ["a@[127.0.0.1\r\n\tX]"],
            'lone CR in a quoted local part' => ["\"\r\"@example.test"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('foldedProvider')]
    public function testControlFoldedLineBreakStaysValid(string $address): void
    {
        self::assertTrue((new \Egulias\EmailValidator\EmailValidator())->isValid($address, new \Egulias\EmailValidator\Validation\RFCValidation()));
    }
}

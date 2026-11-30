<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-526c-px8p-72x8')]
final class OtphpHotpCounterTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\OtphpSubprocess;

    private const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    public function testLastCounterFromUriIsExhaustedWithoutAWindow(): void
    {
        $otp = $this->load(counter: (string) PHP_INT_MAX);

        $this->assertSame(
            ['wrong' => false, 'correct' => false, 'counter' => PHP_INT_MAX],
            [
                'wrong' => $otp->verify($this->codeMatchingNoCounter(otp: $otp, first: PHP_INT_MAX, last: PHP_INT_MAX)),
                'correct' => $otp->verify($otp->at(PHP_INT_MAX)),
                'counter' => $otp->getCounter(),
            ],
        );
    }

    public function testLastCounterPassedToVerifyIsNotAccepted(): void
    {
        $otp = $this->load(counter: '0');

        $this->assertSame(
            ['wrong' => false, 'correct' => false, 'counter' => 0],
            [
                'wrong' => $otp->verify($this->codeMatchingNoCounter(otp: $otp, first: PHP_INT_MAX, last: PHP_INT_MAX), PHP_INT_MAX),
                'correct' => $otp->verify($otp->at(PHP_INT_MAX), PHP_INT_MAX),
                'counter' => $otp->getCounter(),
            ],
        );
    }

    public function testWrongCodeWithAWindowEndingAtTheLargestIntegerIsRejected(): void
    {
        $otp = $this->load(counter: (string) (PHP_INT_MAX - 10));
        $wrong = $this->codeMatchingNoCounter(otp: $otp, first: PHP_INT_MAX - 10, last: PHP_INT_MAX);

        $this->assertSame(
            ['verified' => false, 'counter' => PHP_INT_MAX - 10],
            ['verified' => $otp->verify($wrong, null, 10), 'counter' => $otp->getCounter()],
        );
    }

    public function testCounterIsExhaustedAfterTheLastAcceptableCode(): void
    {
        $otp = $this->load(counter: (string) (PHP_INT_MAX - 5));

        $accepted = $otp->verify($otp->at(PHP_INT_MAX - 1), null, 10);
        $counterAfterAccept = $otp->getCounter();

        $this->assertSame(
            ['accepted' => true, 'counterAfterAccept' => PHP_INT_MAX, 'verifiedAfterExhaustion' => false],
            [
                'accepted' => $accepted,
                'counterAfterAccept' => $counterAfterAccept,
                'verifiedAfterExhaustion' => $otp->verify($otp->at(PHP_INT_MAX), null, 10),
            ],
        );
    }

    public function testWindowOfTheSmallestIntegerIsRejectedWithTheDocumentedException(): void
    {
        $otp = \OTPHP\HOTP::create(self::SECRET);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The window is out of range.');

        $otp->verify('755224', 0, PHP_INT_MIN);
    }

    public function testControlCodeInsideTheWindowIsAcceptedAndTheCounterMovesPastIt(): void
    {
        $otp = \OTPHP\HOTP::create(self::SECRET);

        $this->assertSame(
            ['accepted' => true, 'counter' => 4, 'replayed' => false, 'acceptedWithNegativeWindow' => true, 'counterAfterNegativeWindow' => 6],
            [
                'accepted' => $otp->verify('969429', 0, 3),
                'counter' => $otp->getCounter(),
                'replayed' => $otp->verify('969429', null, 3),
                'acceptedWithNegativeWindow' => $otp->verify('254676', null, -1),
                'counterAfterNegativeWindow' => $otp->getCounter(),
            ],
        );
    }

    public function testControlCodeOneCounterBeyondTheWindowIsRejected(): void
    {
        $otp = \OTPHP\HOTP::create(self::SECRET);

        $this->assertSame(
            ['verified' => false, 'counter' => 0],
            ['verified' => $otp->verify('969429', 0, 2), 'counter' => $otp->getCounter()],
        );
    }

    public function testControlVerifyWithoutAWindowChecksOnlyTheCurrentCounter(): void
    {
        $otp = \OTPHP\HOTP::create(self::SECRET);

        $this->assertSame(
            ['accepted' => true, 'counter' => 1],
            ['accepted' => $otp->verify('755224'), 'counter' => $otp->getCounter()],
        );
        $this->assertSame(
            ['returned' => false],
            $this->callOnProvisionedOtp(
                uri: 'otpauth://hotp/Alice?secret=' . self::SECRET,
                method: 'verify',
                arguments: ['000000'],
            ),
        );
    }

    private function load(string $counter): \OTPHP\HOTP
    {
        $otp = \OTPHP\Factory::loadFromProvisioningUri('otpauth://hotp/Alice?secret=' . self::SECRET . '&counter=' . $counter);
        $this->assertInstanceOf(\OTPHP\HOTP::class, $otp);

        return $otp;
    }

    private function codeMatchingNoCounter(\OTPHP\HOTP $otp, int $first, int $last): string
    {
        $codes = [];
        for ($counter = $last; $counter >= $first; --$counter) {
            $codes[$otp->at($counter)] = true;
        }

        for ($candidate = 0; $candidate < 1000000; ++$candidate) {
            $code = str_pad((string) $candidate, 6, '0', STR_PAD_LEFT);
            if (!isset($codes[$code])) {
                return $code;
            }
        }

        $this->fail('Every six-digit code matches a counter in the range.');
    }
}

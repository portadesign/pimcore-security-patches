<?php

declare(strict_types=1);

require $argv[1];

try {
    $otp = OTPHP\Factory::loadFromProvisioningUri($argv[2]);
    $outcome = ['returned' => $otp->{$argv[3]}(...json_decode($argv[4], true, 4, JSON_THROW_ON_ERROR))];
} catch (InvalidArgumentException $exception) {
    $outcome = ['thrown' => InvalidArgumentException::class, 'message' => $exception->getMessage()];
} catch (Throwable $throwable) {
    $outcome = ['thrown' => get_class($throwable), 'message' => $throwable->getMessage()];
}

echo "\nOUTCOME:", json_encode($outcome, JSON_THROW_ON_ERROR), "\n";

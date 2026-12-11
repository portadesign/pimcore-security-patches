<?php

declare(strict_types=1);

[, $port, $logFile] = $argv;

$server = stream_socket_server('tcp://127.0.0.1:' . $port, $errorCode, $errorMessage);

if (false === $server) {
    fwrite(STDERR, $errorMessage);

    exit(1);
}

while (true) {
    $client = @stream_socket_accept($server, timeout: 3600);

    if (false === $client) {
        continue;
    }

    stream_set_timeout($client, seconds: 1);
    $request = '';

    while (!str_contains($request, "\r\n\r\n")) {
        $chunk = fread($client, length: 4096);

        if (false === $chunk || '' === $chunk) {
            break;
        }

        $request .= $chunk;
    }

    $requestLine = strtok($request, "\r\n");

    if (false === $requestLine || '' === $requestLine) {
        fclose($client);

        continue;
    }

    file_put_contents($logFile, $requestLine . "\n", FILE_APPEND | LOCK_EX);

    if (str_starts_with($requestLine, 'CONNECT ')) {
        $response = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    } elseif (str_contains($requestLine, '/redirect')) {
        $response = "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.9/after.css\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    } else {
        $body = '.probe{color:#654321}';
        $response = "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: " . strlen($body) . "\r\nConnection: close\r\n\r\n" . $body;
    }

    fwrite($client, $response);
    fclose($client);
}

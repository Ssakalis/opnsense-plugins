<?php

// SPDX-License-Identifier: BSD-2-Clause
declare(strict_types=1);

// Local CLI protocol for the root worker. No untrusted arguments, raw model
// serialization, PHP exception details or configd output cross this boundary.
if (PHP_SAPI !== 'cli') {
    exit(1);
}
ini_set('display_errors', '0');
ini_set('log_errors', '0');
ob_start();
try {
    require_once 'script/load_phalcon.php';
    require_once 'util.inc';
    require_once 'config.inc';
    require_once 'interfaces.inc';
    require_once 'system.inc';
    require_once __DIR__ . '/native.php';
    $request = json_decode(stream_get_contents(STDIN, 131073), true, 16, JSON_THROW_ON_ERROR);
    $reply = MullvadRotator\dispatch($request);
} catch (MullvadRotator\Refusal $e) {
    $reply = ['ok' => false, 'error' => $e->getMessage()];
} catch (Throwable $e) {
    $reply = ['ok' => false, 'error' => 'adapter_unavailable'];
}
ob_end_clean();
echo json_encode($reply, JSON_INVALID_UTF8_SUBSTITUTE), PHP_EOL;

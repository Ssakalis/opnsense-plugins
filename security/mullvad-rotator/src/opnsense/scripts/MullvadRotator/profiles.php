<?php

if (PHP_SAPI !== 'cli') {
    exit(1);
}
ini_set('log_errors', '0');
require_once 'script/load_phalcon.php';
require_once __DIR__ . '/model.php';

try {
    echo json_encode(profiles(json_decode(stream_get_contents(STDIN), true, 16, JSON_THROW_ON_ERROR)), JSON_THROW_ON_ERROR);
} catch (Throwable $e) {
    echo '{"ok":false,"error":"profile_model_error"}';
}

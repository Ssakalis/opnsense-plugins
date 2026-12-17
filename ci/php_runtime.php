<?php

// SPDX-License-Identifier: BSD-2-Clause
// setup-php must supply the requested CLI, including an exact Phalcon build.
$loaded = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
$required = ['phalcon', 'dom', 'simplexml', 'gettext', 'ctype', 'posix', 'pdo'];
$missing = array_filter($required, static fn ($name) => !extension_loaded($name));
if ($missing) {
    fwrite(STDERR, 'Missing PHP extensions: ' . implode(', ', $missing) . PHP_EOL);
    exit(1);
}
$phalcon = phpversion('phalcon');
printf("Loaded PHP %s, Phalcon %s, extensions %s\n", PHP_VERSION, $phalcon, implode(', ', $required));
if ($argc !== 3 || !in_array($loaded, ['8.4', '8.5'], true) || $argv[1] !== $loaded || $argv[2] !== $phalcon) {
    fwrite(STDERR, "PHP or Phalcon version does not match the regression matrix.\n");
    exit(1);
}

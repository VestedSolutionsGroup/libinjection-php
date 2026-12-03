<?php

/**
 * Benchmark: time per call for typical short values and for large values,
 * including worst-case shapes, plus peak memory.
 *
 * Usage: php bench/benchmark.php [--iterations=N]
 *
 * Copyright (c) 2026, Vested Solutions Group. BSD 3-Clause licence: see LICENSE.
 */

declare(strict_types=1);

use VestedSolutionsGroup\LibInjection\LibInjection;

require dirname(__DIR__) . '/vendor/autoload.php';

$options = getopt('', ['iterations:']);
$iterations = max(1, (int) ($options['iterations'] ?? 20000));

$short = [
    'plain word' => 'hello',
    'email' => 'someone@example.com',
    'sentence' => 'The quick brown fox jumps over the lazy dog.',
    'number' => '12345',
    'url' => 'https://example.com/path?query=1&other=two',
    "name with quote" => "O'Reilly",
    'sqli' => "1' OR '1'='1' -- ",
    'sqli union' => '-1 UNION SELECT username, password FROM users',
    'xss' => '<script>alert(document.cookie)</script>',
    'xss attr' => '" onmouseover="alert(1)',
];

$kb64 = 65536;
$large = [
    'lorem text' => substr(str_repeat('Lorem ipsum dolor sit amet, consectetur adipiscing elit. ', 1200), 0, $kb64),
    'random bytes' => random_bytes($kb64),
    'html page' => substr(str_repeat('<p class="x">Hello <b>world</b> &amp; friends</p>' . "\n", 1400), 0, $kb64),
    'json' => substr(str_repeat('{"id":12345,"name":"widget","tags":["a","b"],"price":9.99},', 1100), 0, $kb64),
    'many commas (folds all)' => substr(str_repeat('1,', $kb64), 0, $kb64),
    'operators (folds all)' => substr(str_repeat('1+', $kb64), 0, $kb64),
    'whitespace' => str_repeat(' ', $kb64),
    'NUL bytes' => str_repeat("\0", $kb64),
    'quotes' => str_repeat("'", $kb64),
    'backslashes + quotes' => substr(str_repeat("\\\\\\'", $kb64), 0, $kb64),
    'unclosed comment' => '/*' . str_repeat('*', $kb64 - 2),
    'dollar tags' => substr('$a$' . str_repeat('$a', $kb64), 0, $kb64),
    'html comment dashes' => '<!--' . str_repeat("-\0", ($kb64 - 4) >> 1),
    'many attributes' => '<a ' . substr(str_repeat('x=1 ', $kb64), 0, $kb64 - 3),
    'url whitespace' => '<a href="' . str_repeat(' ', $kb64 - 12) . '">',
    'entities in url' => '<a href="' . substr(str_repeat('&#x09;', $kb64), 0, $kb64 - 12) . '">',
    'many tags' => substr(str_repeat('<b>', $kb64), 0, $kb64),
];

printf("PHP %s, %s\n", PHP_VERSION, extension_loaded('Zend OPcache') && ini_get('opcache.enable_cli') ? 'OPcache on' : 'OPcache off');
printf("%-28s %12s %12s\n", 'Short values', 'sqli µs/call', 'xss µs/call');
foreach ($short as $name => $value) {
    printf("%-28s %12.2f %12.2f\n", $name, timePerCall('sqli', $value, $iterations), timePerCall('xss', $value, $iterations));
}

printf("\n%-28s %12s %12s\n", '64 KB values', 'sqli ms/call', 'xss ms/call');
$worst = 0.0;
foreach ($large as $name => $value) {
    $n = 5;
    $sqli = timePerCall('sqli', $value, $n) / 1000;
    $xss = timePerCall('xss', $value, $n) / 1000;
    $worst = max($worst, $sqli, $xss);
    printf("%-28s %12.2f %12.2f\n", $name . ' (' . strlen($value) . ' B)', $sqli, $xss);
}
printf("\nSlowest 64 KB call: %.2f ms\n", $worst);
printf("Peak memory: %.1f MB\n", memory_get_peak_usage(true) / 1048576);

function timePerCall(string $fn, string $value, int $iterations): float
{
    // warm up
    LibInjection::$fn($value);
    $start = hrtime(true);
    for ($i = 0; $i < $iterations; ++$i) {
        LibInjection::$fn($value);
    }
    return (hrtime(true) - $start) / $iterations / 1000;
}

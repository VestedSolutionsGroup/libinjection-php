<?php

/**
 * Differential test: compares this PHP translation with the upstream C
 * library on the upstream corpora and on random and mutated inputs.
 *
 * Usage:
 *   php tools/differential/run.php <upstream-checkout> [--random=N] [--seed=S] [--build-dir=DIR]
 *
 * <upstream-checkout> is a clone of https://github.com/libinjection/libinjection
 * at the commit recorded in src/Sqli/SqliData.php. The oracle (oracle.c) is
 * compiled with the system C compiler into --build-dir (default: a temporary
 * directory), outside this repository.
 *
 * For every input it compares: the libinjection_sqli() result and
 * fingerprint, the fingerprint and check result in each of the five SQL
 * contexts, libinjection_is_xss() in each of the five HTML contexts, and the
 * libinjection_xss() result. It prints the counts and every mismatch, and
 * exits non-zero if there is any mismatch.
 *
 * Copyright (c) 2026, Vested Solutions Group. BSD 3-Clause licence: see LICENSE.
 */

declare(strict_types=1);

use VestedSolutionsGroup\LibInjection\LibInjection;
use VestedSolutionsGroup\LibInjection\Sqli\SqliState;
use VestedSolutionsGroup\LibInjection\Xss\XssDetector;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

ini_set('memory_limit', '2G');

// options may come before or after the checkout path
$options = [];
$upstream = null;
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--(random|seed|build-dir)=(.*)$/', $arg, $m)) {
        $options[$m[1]] = $m[2];
    } elseif ($upstream === null && !str_starts_with($arg, '--')) {
        $upstream = $arg;
    } else {
        fwrite(STDERR, "unknown argument: $arg\n");
        exit(2);
    }
}
if ($upstream === null || !is_file("$upstream/src/libinjection_sqli.c")) {
    fwrite(STDERR, "usage: php {$argv[0]} <upstream-checkout> [--random=N] [--seed=S] [--build-dir=DIR]\n");
    exit(2);
}
$randomCount = (int) ($options['random'] ?? 300000);
$seed = (int) ($options['seed'] ?? 20261203);
$buildDir = $options['build-dir'] ?? sys_get_temp_dir() . '/libinjection-php-differential';

// --- build the oracle ------------------------------------------------------

if (!is_dir($buildDir) && !mkdir($buildDir, 0777, true)) {
    fwrite(STDERR, "cannot create $buildDir\n");
    exit(2);
}
$oracle = "$buildDir/oracle";
$src = "$upstream/src";
$cmd = sprintf(
    'cc -O2 -I%s -o %s %s %s %s %s 2>&1',
    escapeshellarg($src),
    escapeshellarg($oracle),
    escapeshellarg(__DIR__ . '/oracle.c'),
    escapeshellarg("$src/libinjection_sqli.c"),
    escapeshellarg("$src/libinjection_xss.c"),
    escapeshellarg("$src/libinjection_html5.c"),
);
exec($cmd, $out, $status);
if ($status !== 0) {
    fwrite(STDERR, "oracle build failed:\n" . implode("\n", $out) . "\n");
    exit(2);
}
$upstreamCommit = trim((string) shell_exec('git -C ' . escapeshellarg($upstream) . ' rev-parse HEAD 2>/dev/null'));
echo "Upstream checkout: " . ($upstreamCommit !== '' ? $upstreamCommit : 'unknown commit') . "\n";
echo "Translation tracks: " . LibInjection::UPSTREAM_COMMIT . "\n";
if ($upstreamCommit !== '' && $upstreamCommit !== LibInjection::UPSTREAM_COMMIT) {
    echo "WARNING: the checkout is not at the tracked commit\n";
}

// --- inputs ----------------------------------------------------------------

mt_srand($seed);

/** @var array<string, list<string>> $sets */
$sets = [];

// upstream corpora, decoded as upstream's reader.c does
$corpus = [];
foreach (glob("$upstream/data/*.txt") ?: [] as $file) {
    foreach (file($file) ?: [] as $line) {
        $line = rtrim($line, " \n\t\r");
        if ($line === '' || $line[0] === '#') {
            continue;
        }
        $corpus[] = modpUrlDecode($line);
    }
}
$sets['corpora (data/*.txt)'] = $corpus;

// inputs of the upstream test files
$testInputs = [];
foreach (glob("$upstream/tests/*.txt") ?: [] as $file) {
    $text = (string) file_get_contents($file);
    if (preg_match('/--INPUT--\n(.*)--EXPECTED--\n/s', $text, $m)) {
        $testInputs[] = rtrim($m[1], " \n\t\r");
    }
}
$sets['test file inputs (tests/*.txt)'] = $testInputs;

$seeds = array_merge($corpus, $testInputs);

$sets['edge cases'] = edgeCases();
$sets['random tokens'] = [];
$sets['random bytes'] = [];
$sets['mutated corpus'] = [];
for ($i = 0; $i < $randomCount; ++$i) {
    $kind = $i % 3;
    if ($kind === 0) {
        $sets['random tokens'][] = randomTokens();
    } elseif ($kind === 1) {
        $sets['mutated corpus'][] = mutate($seeds[mt_rand(0, count($seeds) - 1)], $seeds);
    } else {
        $sets['random bytes'][] = randomBytes(mt_rand(0, 48));
    }
}

// --- run -------------------------------------------------------------------

$totalInputs = 0;
$totalMismatches = 0;
$started = microtime(true);
foreach ($sets as $name => $inputs) {
    $expected = runOracle($oracle, $inputs);
    $mismatches = 0;
    $sqliHits = 0;
    $xssHits = 0;
    foreach ($inputs as $k => $input) {
        $actual = phpLine($input);
        if ($actual[0] === '1') {
            $sqliHits++;
        }
        if (substr($actual, -2) !== ' 0') {
            $xssHits++;
        }
        if ($actual !== $expected[$k]) {
            $mismatches++;
            if ($mismatches <= 50) {
                echo "MISMATCH [$name #$k] input (hex): " . bin2hex($input) . "\n";
                echo "  input (printable): " . printable($input) . "\n";
                echo "  C:   {$expected[$k]}\n";
                echo "  PHP: $actual\n";
            }
        }
    }
    $totalInputs += count($inputs);
    $totalMismatches += $mismatches;
    printf(
        "%-32s %8d inputs  %7d SQLi  %7d XSS  %d mismatches\n",
        $name,
        count($inputs),
        $sqliHits,
        $xssHits,
        $mismatches,
    );
}
printf("TOTAL %d inputs, %d mismatches (%.1fs, seed %d)\n", $totalInputs, $totalMismatches, microtime(true) - $started, $seed);
exit($totalMismatches === 0 ? 0 : 1);

// --- helpers ---------------------------------------------------------------

/**
 * @param list<string> $inputs
 * @return list<string>
 */
function runOracle(string $oracle, array $inputs): array
{
    $tmpIn = tempnam(sys_get_temp_dir(), 'lidiff');
    $fh = fopen($tmpIn, 'wb');
    foreach ($inputs as $input) {
        fwrite($fh, pack('V', strlen($input)) . $input);
    }
    fclose($fh);
    $output = shell_exec(escapeshellarg($oracle) . ' < ' . escapeshellarg($tmpIn));
    unlink($tmpIn);
    $lines = explode("\n", rtrim((string) $output, "\n"));
    if (count($inputs) === 0) {
        return [];
    }
    if (count($lines) !== count($inputs)) {
        fwrite(STDERR, 'oracle returned ' . count($lines) . ' lines for ' . count($inputs) . " inputs\n");
        exit(2);
    }
    return $lines;
}

function phpLine(string $input): string
{
    $result = LibInjection::sqli($input, $fingerprint);
    $line = $result->value . ' ' . ($fingerprint !== '' ? $fingerprint : '-');
    $state = new SqliState($input);
    foreach (
        [
            SqliState::FLAG_QUOTE_NONE | SqliState::FLAG_SQL_ANSI,
            SqliState::FLAG_QUOTE_NONE | SqliState::FLAG_SQL_MYSQL,
            SqliState::FLAG_QUOTE_SINGLE | SqliState::FLAG_SQL_ANSI,
            SqliState::FLAG_QUOTE_SINGLE | SqliState::FLAG_SQL_MYSQL,
            SqliState::FLAG_QUOTE_DOUBLE | SqliState::FLAG_SQL_MYSQL,
        ] as $flags
    ) {
        $fp = $state->fingerprint($flags);
        $line .= ' ' . ($fp !== '' ? $fp : '-') . ':' . ($state->checkFingerprint() ? 1 : 0);
    }
    for ($flags = 0; $flags < 5; ++$flags) {
        $line .= ' ' . XssDetector::isXss($input, $flags)->value;
    }
    return $line . ' ' . LibInjection::xss($input)->value;
}

/** URL decoding exactly as upstream's reader.c (modp_url_decode). */
function modpUrlDecode(string $s): string
{
    $out = '';
    $len = strlen($s);
    $i = 0;
    while ($i < $len) {
        $c = $s[$i];
        if ($c === '+') {
            $out .= ' ';
            $i += 1;
        } elseif ($c === '%' && $i + 2 < $len && ctype_xdigit($s[$i + 1]) && ctype_xdigit($s[$i + 2])) {
            $out .= chr((int) hexdec($s[$i + 1] . $s[$i + 2]));
            $i += 3;
        } else {
            $out .= $c;
            $i += 1;
        }
    }
    return $out;
}

function printable(string $s): string
{
    $s = strlen($s) > 200 ? substr($s, 0, 200) . '...' : $s;
    return (string) preg_replace_callback('/[^\x20-\x7E]/', fn ($m) => sprintf('\\x%02X', ord($m[0])), $s);
}

function randomBytes(int $n): string
{
    $s = '';
    for ($i = 0; $i < $n; ++$i) {
        $s .= chr(mt_rand(0, 255));
    }
    return $s;
}

/** @return list<string> */
function tokens(): array
{
    static $tokens = [
    // SQL
    'SELECT', 'select', 'UNION', 'union all', 'ALL', 'FROM', 'WHERE', 'OR', 'or', 'AND', '&&', '||',
    'NOT', 'not', 'IN', 'LIKE', 'not like', 'IS', 'NULL', 'null', '\\N', 'INTO', 'OUTFILE', 'DUMPFILE',
    'IF', 'if', 'WAITFOR', 'DELAY', 'sleep', 'benchmark', 'CHAR', 'CAST', 'AS', 'COLLATE', 'utf8_bin',
    'user', 'USER', 'user_id', 'database', 'version', 'current_user', 'password', 'ORDER BY', 'GROUP BY',
    'LIMIT', 'HAVING', 'EXEC', 'xp_cmdshell', 'sp_password', 'DECLARE', 'BEGIN', 'END', 'CASE', 'WHEN',
    'THEN', 'ELSE', 'DROP', 'TABLE', 'INSERT', 'VALUES', 'UPDATE', 'SET', 'DELETE', 'TRUE', 'false',
    '::', 'int', 'varchar', '@@version', '@', '@@', '@`x`', "@'x'", '$$', '$a$', '$tag$', '$1,000.00', '$.',
    "N'x'", "n'", "E'", "U&'x'", "q'[x]'", "Q'{x}'", "nq'<x>'", "x'4142'", "X'zz'", "b'0101'", "B'2'",
    '0x41', '0X', '0b01', '0b', '1', '0', '42', '1.5', '.5', '1.', '1.e', '1e5', '1E+', '1.2f', '1d', '1fUNION',
    '--', '-- ', '---', '#', '/*', '*/', '/*!', '/*/*', '{', '}', '{``', '[', ']', '(', ')', ',', ';', ';;',
    '.', '`', '``', '`f`', '=', '<>', '!=', '<=>', '<=', '>=', '!!', '~', '!', '+', '-', '*', '/', '%', '^',
    '&', '|', ':', '?', '\\', "'", '"', "''", '""', "\\'", '\\"', "'1'='1", '"x"="x', 'a.b', 'select.1',
    'select`x`', 'sp_password',
    // HTML / XSS
    '<', '>', '/>', '</', '<!', '<!--', '-->', '--!>', '<!DOCTYPE', '<![CDATA[', ']]>', '<?', '<%', '%>',
    '<script>', '<SCRIPT', '<scr' . "\0" . 'ipt>', '<svg', '<xsl', '<img', '<a', '<iframe', '<style', '<base',
    '<xml', '<embed', '<object', '<div', '<p', ' src=', ' href=', ' onload=', ' onclick', ' ONERROR=',
    ' onfoo=', ' on', ' style=', ' xmlns=', ' xlink:href=', ' attributename=', ' values=', ' formaction=',
    ' datasrc=', ' filter=', 'javascript:', 'JaVaScRiPt:', 'java&#09;script:', 'ja&Tab;vascript:',
    'ja&NewLine;va', '&#106;avascript:', '&#x6A;avascript', '&#x;', '&#', '&#x110000;', '&#330;', '&amp;',
    'data:', 'view-source:', 'vbscript:', 'alert(1)', '[if', 'import', 'ENTITY', 'x=', '="', "='", '=`',
    // whitespace and odd bytes
    ' ', ' ', '  ', "\t", "\n", "\r", "\x0B", "\x0C", "\0", "\xA0", "\x80", "\xFF", "\xC3\xA9", "\x7F",
    ];
    return $tokens;
}

function randomTokens(): string
{
    $n = mt_rand(1, 12);
    $s = '';
    for ($i = 0; $i < $n; ++$i) {
        $s .= tokens()[mt_rand(0, count(tokens()) - 1)];
        if (mt_rand(0, 3) === 0) {
            $s .= ' ';
        }
    }
    return $s;
}

/**
 * @param list<string> $seeds
 */
function mutate(string $s, array $seeds): string
{
    $steps = mt_rand(1, 4);
    for ($k = 0; $k < $steps; ++$k) {
        $len = strlen($s);
        $p = $len > 0 ? mt_rand(0, $len) : 0;
        switch (mt_rand(0, 7)) {
            case 0: // delete a byte range
                if ($len > 0) {
                    $s = substr($s, 0, min($p, $len - 1)) . substr($s, min($p, $len - 1) + mt_rand(1, 3));
                }
                break;
            case 1: // insert a token
                $s = substr($s, 0, $p) . tokens()[mt_rand(0, count(tokens()) - 1)] . substr($s, $p);
                break;
            case 2: // replace a byte
                if ($len > 0) {
                    $q = min($p, $len - 1);
                    $s[$q] = chr(mt_rand(0, 255));
                }
                break;
            case 3: // splice with another seed
                $other = $seeds[mt_rand(0, count($seeds) - 1)];
                $s = substr($s, 0, $p) . substr($other, mt_rand(0, strlen($other)));
                break;
            case 4: // flip case of a byte
                if ($len > 0) {
                    $q = min($p, $len - 1);
                    $s[$q] = ctype_alpha($s[$q]) ? ($s[$q] ^ ' ') : $s[$q];
                }
                break;
            case 5: // truncate
                $s = substr($s, 0, $p);
                break;
            case 6: // prefix a quote or bracket
                $s = ["'", '"', '`', ')', '>', '"><', "'>"][mt_rand(0, 6)] . $s;
                break;
            default: // duplicate a slice
                $s = substr($s, 0, $p) . substr($s, $p, mt_rand(1, 10)) . substr($s, $p);
                break;
        }
    }
    return $s;
}

/**
 * Hand-written cases around the translation's riskiest spots: NUL and
 * high bytes, 31-byte token truncation, the end of the input.
 *
 * @return list<string>
 */
function edgeCases(): array
{
    $cases = ['', "\0", "\xFF", "\xA0", ' ', "'", '"', '`', '$', '@', '\\', '<', '&', '-', '/', '#', '1', 'a'];
    foreach (['', "'", '"'] as $q) {
        foreach (
            [
                "1\x801--", "1\xFF--", "1 --", "1/*", "1--", "1-- x", "1#", "a/*", "a--",
                "q'\x80x'", "q'\x20x'", "q'!x!'", "b'0\x001'", "x'a\x00b'", '$a' . "\0" . 'b$x$a' . "\0" . 'b$',
                "\$1\x00", "0x\x00", "1.\x00", "@a\x00b", "[a\x00]", "N'\x00'", "`a\x00b`",
                str_repeat('a', 31) . '.1', str_repeat('a', 32) . ' union', 'select ' . str_repeat('b', 40),
                "' union select " . str_repeat('x', 30) . ' from t--', 'union' . str_repeat(' ', 30) . 'all',
                "1 union\x00select", "select\x00from", "{ ``.``.id }", "{a b}", "1;if(1)", '1 collate a_b',
            ] as $body
        ) {
            $cases[] = $q . $body;
        }
    }
    foreach (
        [
            '<a href="  java' . "\0" . 'script:x">', "<a href='\x01\x02javascript:x'>", '<a href=&#0;javascript:>',
            '<a href="&#x0000006A;avascript:">', '<a href="&#1114111;">', '<a href="&#x10FFFF;avascript">',
            "<a href=\"ja\tva\rsc\nript:\">", '<a href="&#32;javascript:">', '<a href=" &#9;data:x">',
            "<scr\0ipt>", "<\0script>", "<s\0vg>", '<a on' . "\0" . 'click=x>', '<a onclick' . "\0" . '=x>',
            '<a xml' . "\0" . 'ns=x>', "<a\0 b=c>", '<!-' . "\0" . '->x', '<!--' . "\0\0" . '-->', '<!--x-' . "\0" . '!>',
            '<![CDATA[x]]', '<![CDATA[x]]>', '<!doctype html>', '<%x%', '<%x%>', '<?import>', '<!ENTITY x>',
            "<a b='x'/>", '<a b=x/>', '<a / / />', '<a///>', '<a/b>', '</a b>', '</>', '<//', '<a b= >',
            '<a b="`">', '<a attributename=onclick>', '<a attributename="href">', '<a style=>', '<a style>',
        ] as $html
    ) {
        $cases[] = $html;
        $cases[] = '">' . $html;
        $cases[] = "'>" . $html;
        $cases[] = 'x ' . $html;
    }
    return $cases;
}

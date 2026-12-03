<?php

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Tests;

use PHPUnit\Framework\TestCase;
use VestedSolutionsGroup\LibInjection\LibInjection;
use VestedSolutionsGroup\LibInjection\Result;

/**
 * Upstream's sample corpora (tests/fixtures/upstream/data), read and decoded
 * as upstream's src/reader.c does, with upstream's `make check` limits.
 *
 * The exact counts are what the C library gives at the tracked commit
 * (checked with tools/differential/run.php); update them together with
 * the fixtures when moving to a newer upstream commit.
 */
final class UpstreamCorpusTest extends TestCase
{
    private const DIR = __DIR__ . '/fixtures/upstream/data';

    public function testSqliSamplesAreDetected(): void
    {
        [$total, $flagged] = self::countFlagged('sqli-*.txt', static fn (string $s): Result => LibInjection::sqli($s));
        $missed = $total - $flagged;
        self::assertLessThanOrEqual(18, $missed, 'upstream limit: at most 18 SQLi samples missed');
        self::assertSame(17, $missed, 'the C library misses exactly 17 SQLi samples');
    }

    public function testFalsePositivesStayWithinLimit(): void
    {
        [, $flagged] = self::countFlagged('false_*.txt', static fn (string $s): Result => LibInjection::sqli($s));
        self::assertLessThanOrEqual(21, $flagged, 'upstream limit: at most 21 false positives');
        self::assertSame(21, $flagged, 'the C library flags exactly 21 of these benign samples');
    }

    public function testXssSamplesAreDetected(): void
    {
        [$total, $flagged] = self::countFlagged('xss*', static fn (string $s): Result => LibInjection::xss($s));
        $missed = $total - $flagged;
        self::assertLessThanOrEqual(20, $missed, 'upstream limit: at most 20 XSS samples missed');
        self::assertSame(20, $missed, 'the C library misses exactly 20 XSS samples');
    }

    /**
     * @param callable(string): Result $check
     * @return array{int, int} number of samples, number flagged
     */
    private static function countFlagged(string $pattern, callable $check): array
    {
        $files = glob(self::DIR . '/' . $pattern) ?: [];
        self::assertNotEmpty($files);
        $total = 0;
        $flagged = 0;
        foreach ($files as $file) {
            $fh = fopen($file, 'rb');
            self::assertNotFalse($fh);
            // reader.c reads with fgets() into an 8192-byte buffer
            while (($line = fgets($fh, 8192)) !== false) {
                $line = rtrim($line, " \n\t\r");
                if ($line === '' || $line[0] === '#') {
                    continue;
                }
                $total++;
                if ($check(self::urlDecode($line)) !== Result::Benign) {
                    $flagged++;
                }
            }
            fclose($fh);
        }
        return [$total, $flagged];
    }

    /** reader.c's modp_url_decode(). */
    private static function urlDecode(string $s): string
    {
        return (string) preg_replace_callback(
            '/\+|%([0-9A-Fa-f]{2})/',
            static fn (array $m): string => $m[0] === '+' ? ' ' : chr((int) hexdec($m[1])),
            $s,
        );
    }
}

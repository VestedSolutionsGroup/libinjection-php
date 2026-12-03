<?php

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Tests;

use PHPUnit\Framework\TestCase;
use VestedSolutionsGroup\LibInjection\LibInjection;
use VestedSolutionsGroup\LibInjection\Result;

/**
 * Inputs where a PHP translation most easily drifts from C: NUL and
 * high-bit bytes (C's char is signed; its strchr() also matches NUL),
 * the 31-byte limit on token text, HTML entities and NULs in tag and
 * attribute names. Expected values come from the C library at the tracked
 * commit (tools/differential/oracle.c).
 */
final class ByteSemanticsTest extends TestCase
{
    /**
     * @return list<array{string, int, string, int}> input, C sqli result, C fingerprint, C xss result
     */
    public static function cases(): array
    {
        return [
            ["1\x80--", 0, '', 0],
            ["1\xFF/*", 0, '', 0],
            ["1x--", 0, '', 0],
            ["1 --", 1, '1c', 0],
            ["q'\x80x' union select 1", 0, '', 0],
            ["q'!x!' union select 1", 1, 'sUE1', 0],
            ["b'0\x001' union select 1", 1, '1UE1', 0],
            ["\$1\x00 union select 1", 1, '1UE1', 0],
            ["1 union\x00select 1", 1, '1UE1', 0],
            ["1 or \xA0 1=1", 1, '1&1', 0],
            ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa union select 1--", 1, 'nUE1c', 0],
            ["union                              all select 1", 1, 'UE1', 0],
            ["1 UNION ALL SELECT 1", 1, '1UE1', 0],
            ["-1 OR 1#", 1, '1&1c', 0],
            ["1/*!union*/select", 1, 'X', 0],
            ["{ ``.``.id }", 1, 'X', 0],
            ["<scr\x00ipt>", 0, '', 1],
            ["<s\x00vg>", 0, '', 0],
            ["<a on\x00click=x>", 0, '', 0],
            ["<a onclickfoo=x>", 0, '', 1],
            ["<a o\x00nclick=x>", 0, '', 0],
            ["<a href=\"\x01 java\x09script:x\">", 0, '', 1],
            ["<a href=\"\xC2\xA0javascript:x\">", 0, '', 1],
            ["<a href=\"ja&Tab;vascript:x\">", 0, '', 1],
            ["<a href=\"ja&tab;vascript:x\">", 0, '', 0],
            ["<a href=\"&#330;avascript:x\">", 0, '', 0],
            ["<a href=\"&#x6A;avascript:x\">", 0, '', 1],
            ["<a href=\"&#106avascript:x\">", 0, '', 1],
            ["<a s\x00tyle=x>", 0, '', 0],
            ["<!--x-\x00\x00->y", 0, '', 0],
            ["<a b=c /", 0, '', 0],
        ];
    }

    /**
     * @dataProvider cases
     */
    public function testMatchesC(string $input, int $sqli, string $fingerprint, int $xss): void
    {
        self::assertSame($sqli, LibInjection::sqli($input, $fp)->value, 'sqli result');
        self::assertSame($fingerprint, $fp, 'sqli fingerprint');
        self::assertSame($xss, LibInjection::xss($input)->value, 'xss result');
    }

    public function testResultValuesMatchC(): void
    {
        // LIBINJECTION_RESULT_TRUE, _FALSE and _ERROR
        self::assertSame(1, Result::Injection->value);
        self::assertSame(0, Result::Benign->value);
        self::assertSame(-1, Result::Error->value);
        self::assertTrue(Result::Error->isSuspicious());
        self::assertFalse(Result::Benign->isSuspicious());
    }

    public function testFingerprintIsClearedWhenBenign(): void
    {
        $fp = 'stale';
        self::assertSame(Result::Benign, LibInjection::sqli('hello world', $fp));
        self::assertSame('', $fp);
        self::assertSame(Result::Benign, LibInjection::sqli('', $fp));
        self::assertSame(Result::Benign, LibInjection::xss(''));
    }
}

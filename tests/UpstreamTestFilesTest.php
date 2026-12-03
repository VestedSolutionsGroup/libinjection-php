<?php

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Tests;

use PHPUnit\Framework\TestCase;
use VestedSolutionsGroup\LibInjection\LibInjection;
use VestedSolutionsGroup\LibInjection\Sqli\SqliState;
use VestedSolutionsGroup\LibInjection\Sqli\Token;
use VestedSolutionsGroup\LibInjection\Xss\Html5State;

/**
 * Runs upstream libinjection's golden test files (tests/fixtures/upstream/tests)
 * the way upstream's src/testdriver.c does: tokenizer, folding, SQLi and
 * HTML5 tokenizer output must match the expected text exactly.
 */
final class UpstreamTestFilesTest extends TestCase
{
    private const DIR = __DIR__ . '/fixtures/upstream/tests';

    private const HTML5_TYPES = [
        Html5State::DATA_TEXT => 'DATA_TEXT',
        Html5State::TAG_NAME_OPEN => 'TAG_NAME_OPEN',
        Html5State::TAG_NAME_CLOSE => 'TAG_NAME_CLOSE',
        Html5State::TAG_NAME_SELFCLOSE => 'TAG_NAME_SELFCLOSE',
        Html5State::TAG_DATA => 'TAG_DATA',
        Html5State::TAG_CLOSE => 'TAG_CLOSE',
        Html5State::ATTR_NAME => 'ATTR_NAME',
        Html5State::ATTR_VALUE => 'ATTR_VALUE',
        Html5State::TAG_COMMENT => 'TAG_COMMENT',
        Html5State::DOCTYPE => 'DOCTYPE',
    ];

    /**
     * @return iterable<string, array{string}>
     */
    public static function files(): iterable
    {
        $files = glob(self::DIR . '/*.txt') ?: [];
        sort($files);
        foreach ($files as $file) {
            yield basename($file) => [$file];
        }
    }

    public function testAllUpstreamFilesArePresent(): void
    {
        self::assertCount(588, glob(self::DIR . '/*.txt') ?: []);
    }

    /**
     * @dataProvider files
     */
    public function testUpstreamFile(string $file): void
    {
        [$name, $input, $expected] = self::parse($file);
        $base = basename($file);

        if (str_contains($base, 'test-tokens-')) {
            $state = new SqliState($input, SqliState::FLAG_QUOTE_NONE | SqliState::FLAG_SQL_ANSI);
            $actual = '';
            while ($state->tokenize()) {
                $actual .= self::printToken($state->current);
            }
        } elseif (str_contains($base, 'test-folding-')) {
            $state = new SqliState($input, SqliState::FLAG_QUOTE_NONE | SqliState::FLAG_SQL_ANSI);
            $actual = '';
            $n = $state->fold();
            for ($i = 0; $i < $n; ++$i) {
                $actual .= self::printToken($state->getToken($i));
            }
        } elseif (str_contains($base, 'test-sqli-')) {
            $actual = LibInjection::sqli($input, $fingerprint)->value !== 0 ? $fingerprint : '';
        } elseif (str_contains($base, 'test-html5-')) {
            $h5 = new Html5State($input, Html5State::DATA_STATE);
            $actual = '';
            while ($h5->next() !== 0) {
                $actual .= self::HTML5_TYPES[$h5->tokenType] . ',' . $h5->tokenLen . ',' . self::cstr($h5->token()) . "\n";
            }
        } elseif (str_contains($base, 'test-xss-')) {
            $actual = (string) LibInjection::xss($input)->value;
        } else {
            self::fail("unknown test type: $base");
        }

        self::assertSame($expected, self::rtrim($actual), "$base: $name");
    }

    /**
     * Same parsing as testdriver.c: --TEST--, --INPUT-- and --EXPECTED--
     * sections; input and expected output are right-trimmed.
     *
     * @return array{string, string, string}
     */
    private static function parse(string $file): array
    {
        $sections = ['', '', ''];
        $current = -1;
        foreach (file($file) ?: [] as $line) {
            if ($current === -1 && $line === "--TEST--\n") {
                $current = 0;
            } elseif ($current === 0 && $line === "--INPUT--\n") {
                $current = 1;
            } elseif ($current === 1 && $line === "--EXPECTED--\n") {
                $current = 2;
            } else {
                self::assertGreaterThanOrEqual(0, $current, "malformed test file: $file");
                $sections[$current] .= $line;
            }
        }
        self::assertSame(2, $current, "malformed test file: $file");
        return [trim($sections[0]), self::rtrim($sections[1]), self::rtrim($sections[2])];
    }

    /** testdriver.c's print_token(). */
    private static function printToken(?Token $t): string
    {
        self::assertNotNull($t);
        $out = $t->type . ' ';
        if ($t->type === 's') {
            $out .= self::printString($t);
        } elseif ($t->type === 'v') {
            $out .= str_repeat('@', $t->count >= 2 ? 2 : ($t->count >= 1 ? 1 : 0)) . self::printString($t);
        } else {
            $out .= self::cstr($t->val);
        }
        return $out . "\n";
    }

    private static function printString(Token $t): string
    {
        return ($t->strOpen !== "\0" ? $t->strOpen : '')
            . self::cstr($t->val)
            . ($t->strClose !== "\0" ? $t->strClose : '');
    }

    /** C's "%s": text up to the first NUL. */
    private static function cstr(string $s): string
    {
        $z = strpos($s, "\0");
        return $z === false ? $s : substr($s, 0, $z);
    }

    /** testdriver.c's modp_rtrim(). */
    private static function rtrim(string $s): string
    {
        return rtrim($s, " \n\t\r");
    }
}

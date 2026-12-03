<?php

/**
 * Part of libinjection-php, a PHP translation of libinjection
 * (https://github.com/libinjection/libinjection).
 *
 * Translated from src/libinjection_sqli.c.
 *
 * Copyright (c) 2012-2016, Nick Galbreath
 * Copyright (c) 2017-2024, libinjection Contributors
 * Copyright (c) 2026, Vested Solutions Group (PHP translation)
 * BSD 3-Clause licence: see LICENSE.
 */

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Sqli;

use VestedSolutionsGroup\LibInjection\Result;

/**
 * SQL injection tokenizer, folder and fingerprint checker
 * (C: struct libinjection_sqli_state and the functions working on it).
 *
 * Translation notes, where PHP and C differ:
 *  - Input is treated as raw bytes. Where the C code compares a plain
 *    (signed, on the platforms upstream targets) char with "<" or "<=",
 *    bytes 0x80-0xFF are treated as negative, as C does.
 *  - C's strspn-like helpers search the accept/reject set with strchr(),
 *    which also matches the NUL byte (the set's terminator). The sets below
 *    therefore include "\0" explicitly.
 *  - A read one byte past the end of the input (which C allows because its
 *    callers pass NUL-terminated strings) reads "\0" here.
 *
 * @internal Use LibInjection::sqli() unless you need the internals.
 */
final class SqliState
{
    public const FLAG_NONE = 0;
    public const FLAG_QUOTE_NONE = 1;
    public const FLAG_QUOTE_SINGLE = 2;
    public const FLAG_QUOTE_DOUBLE = 4;
    public const FLAG_SQL_ANSI = 8;
    public const FLAG_SQL_MYSQL = 16;

    public const TYPE_NONE = "\0";
    public const TYPE_KEYWORD = 'k';
    public const TYPE_UNION = 'U';
    public const TYPE_GROUP = 'B';
    public const TYPE_EXPRESSION = 'E';
    public const TYPE_SQLTYPE = 't';
    public const TYPE_FUNCTION = 'f';
    public const TYPE_BAREWORD = 'n';
    public const TYPE_NUMBER = '1';
    public const TYPE_VARIABLE = 'v';
    public const TYPE_STRING = 's';
    public const TYPE_OPERATOR = 'o';
    public const TYPE_LOGIC_OPERATOR = '&';
    public const TYPE_COMMENT = 'c';
    public const TYPE_COLLATE = 'A';
    public const TYPE_LEFTPARENS = '(';
    public const TYPE_RIGHTPARENS = ')';
    public const TYPE_LEFTBRACE = '{';
    public const TYPE_RIGHTBRACE = '}';
    public const TYPE_DOT = '.';
    public const TYPE_COMMA = ',';
    public const TYPE_COLON = ':';
    public const TYPE_SEMICOLON = ';';
    public const TYPE_TSQL = 'T';
    public const TYPE_UNKNOWN = '?';
    public const TYPE_EVIL = 'X';
    public const TYPE_FINGERPRINT = 'F';
    public const TYPE_BACKSLASH = '\\';

    /** sizeof(stoken_t.val): token text is truncated to TOKEN_SIZE - 1 bytes. */
    public const TOKEN_SIZE = 32;
    public const MAX_TOKENS = 5;

    private const CHAR_NULL = "\0";
    private const CHAR_SINGLE = "'";
    private const CHAR_DOUBLE = '"';
    private const CHAR_TICK = '`';

    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    private const DIGITS = '0123456789';

    /** Bytes the character map sends to parse_white(): 0x00-0x20, 0x7F, 0xA0. */
    private const WHITE_PARSER_BYTES = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F"
        . "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x20\x7F\xA0";

    /** char_is_white(): " \t\n\v\f\r\240" plus NUL (strchr matches the terminator). */
    private const IS_WHITE = [
        ' ' => true, "\t" => true, "\n" => true, "\x0B" => true, "\x0C" => true,
        "\r" => true, "\xA0" => true, "\0" => true,
    ];

    /** Reject set of parse_word(). */
    private const WORD_STOP = " []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0B\x0C\r\"\xA0\0";

    /** Reject set of parse_var(). */
    private const VAR_STOP = " <>:\\?=@!#~+-*/&|^%(),';\t\n\x0B\x0C\r'`\"\0";

    private const HEX_DIGITS = "0123456789ABCDEFabcdef\0";
    private const BIN_DIGITS = "01\0";
    private const MONEY_CHARS = "0123456789.,\0";
    private const MONEY_TAG_CHARS = "abcdefghjiklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\0";

    /** Input; not modified. */
    public readonly string $s;

    /** Input length. */
    public readonly int $slen;

    public int $flags = 0;

    /** Index into $s during tokenization. */
    public int $pos = 0;

    /** @var list<Token> 8 slots: up to 5 tokens plus look-ahead. */
    public array $tokenvec = [];

    /** Token being filled by tokenize(). */
    public Token $current;

    /** Fingerprint of the last run (up to 5 type characters). */
    public string $fingerprint = '';

    /** Number of '--' comments followed by a non-space character. */
    public int $statsCommentDdx = 0;

    /** Number of '#' operators or MySQL end-of-line comments. */
    public int $statsCommentHash = 0;

    /** Number of tokens folded away. */
    public int $statsFolds = 0;

    /** Total tokens processed. */
    public int $statsTokens = 0;

    public function __construct(string $s, int $flags = self::FLAG_NONE)
    {
        $this->s = $s;
        $this->slen = strlen($s);
        for ($i = 0; $i < 8; ++$i) {
            $this->tokenvec[] = new Token();
        }
        $this->reset($flags);
    }

    /**
     * Resets state, keeping the input (C: libinjection_sqli_init/reset).
     */
    public function reset(int $flags = self::FLAG_NONE): void
    {
        if ($flags === 0) {
            $flags = self::FLAG_QUOTE_NONE | self::FLAG_SQL_ANSI;
        }
        $this->flags = $flags;
        $this->pos = 0;
        foreach ($this->tokenvec as $token) {
            $token->clear();
        }
        $this->current = $this->tokenvec[0];
        $this->fingerprint = '';
        $this->statsCommentDdx = 0;
        $this->statsCommentHash = 0;
        $this->statsFolds = 0;
        $this->statsTokens = 0;
    }

    /**
     * Tests the input in its three quoting contexts (C: libinjection_is_sqli).
     */
    public function isSqli(): Result
    {
        if ($this->slen === 0) {
            return Result::Benign;
        }

        // test input "as-is"
        $this->fingerprint(self::FLAG_QUOTE_NONE | self::FLAG_SQL_ANSI);
        if ($this->checkFingerprint()) {
            return Result::Injection;
        }
        if ($this->reparseAsMysql()) {
            $this->fingerprint(self::FLAG_QUOTE_NONE | self::FLAG_SQL_MYSQL);
            if ($this->checkFingerprint()) {
                return Result::Injection;
            }
        }

        // if the input has a single quote, test as if it started with one
        if (str_contains($this->s, self::CHAR_SINGLE)) {
            $this->fingerprint(self::FLAG_QUOTE_SINGLE | self::FLAG_SQL_ANSI);
            if ($this->checkFingerprint()) {
                return Result::Injection;
            }
            if ($this->reparseAsMysql()) {
                $this->fingerprint(self::FLAG_QUOTE_SINGLE | self::FLAG_SQL_MYSQL);
                if ($this->checkFingerprint()) {
                    return Result::Injection;
                }
            }
        }

        // same with a double quote
        if (str_contains($this->s, self::CHAR_DOUBLE)) {
            $this->fingerprint(self::FLAG_QUOTE_DOUBLE | self::FLAG_SQL_MYSQL);
            if ($this->checkFingerprint()) {
                return Result::Injection;
            }
        }

        return Result::Benign;
    }

    /**
     * Fingerprints the input in a single context
     * (C: libinjection_sqli_fingerprint).
     */
    public function fingerprint(int $flags): string
    {
        $this->reset($flags);
        $tlen = $this->fold();
        $tv = $this->tokenvec;

        // PHP's magic backquote comment: a trailing, empty, unclosed `
        if (
            $tlen > 2 && $tv[$tlen - 1]->type === self::TYPE_BAREWORD
            && $tv[$tlen - 1]->strOpen === self::CHAR_TICK
            && $tv[$tlen - 1]->len === 0
            && $tv[$tlen - 1]->strClose === self::CHAR_NULL
        ) {
            $tv[$tlen - 1]->type = self::TYPE_COMMENT;
        }

        $fp = '';
        for ($i = 0; $i < $tlen; ++$i) {
            $fp .= $tv[$i]->type;
        }
        $this->fingerprint = self::cstr($fp);

        // 'X' means the input could not be parsed reliably
        if (str_contains($this->fingerprint, self::TYPE_EVIL)) {
            $this->fingerprint = self::TYPE_EVIL;
            $tv[0]->type = self::TYPE_EVIL;
            $tv[0]->val = self::TYPE_EVIL;
            $tv[1]->type = self::CHAR_NULL;
        }

        return $this->fingerprint;
    }

    /**
     * Blacklist and false-positive checks on the current fingerprint
     * (C: libinjection_sqli_check_fingerprint).
     */
    public function checkFingerprint(): bool
    {
        return $this->blacklist() && $this->notWhitelist();
    }

    public function getToken(int $i): ?Token
    {
        if ($i < 0 || $i > self::MAX_TOKENS) {
            return null;
        }
        return $this->tokenvec[$i];
    }

    /**
     * Reads the next token into $this->current (C: libinjection_sqli_tokenize).
     */
    public function tokenize(): bool
    {
        $slen = $this->slen;
        if ($slen === 0) {
            return false;
        }

        $current = $this->current;
        $current->clear();

        // at the start, in a quote context, pretend the input starts with a quote
        if ($this->pos === 0 && ($this->flags & (self::FLAG_QUOTE_SINGLE | self::FLAG_QUOTE_DOUBLE)) !== 0) {
            $delim = ($this->flags & self::FLAG_QUOTE_SINGLE) !== 0 ? self::CHAR_SINGLE : self::CHAR_DOUBLE;
            $this->pos = $this->parseStringCore(0, $current, $delim, 0);
            $this->statsTokens += 1;
            return true;
        }

        $s = $this->s;
        while ($this->pos < $slen) {
            $this->pos = match (SqliData::CHAR_MAP[ord($s[$this->pos])]) {
                // parse_white() only advances one byte: skip the whole run
                SqliData::PARSE_WHITE => $this->pos + strspn($s, self::WHITE_PARSER_BYTES, $this->pos),
                SqliData::PARSE_OPERATOR1 => $this->parseOperator1(),
                SqliData::PARSE_OTHER => $this->parseOther(),
                SqliData::PARSE_CHAR => $this->parseChar(),
                SqliData::PARSE_HASH => $this->parseHash(),
                SqliData::PARSE_DASH => $this->parseDash(),
                SqliData::PARSE_SLASH => $this->parseSlash(),
                SqliData::PARSE_BACKSLASH => $this->parseBackslash(),
                SqliData::PARSE_OPERATOR2 => $this->parseOperator2(),
                SqliData::PARSE_STRING => $this->parseString(),
                SqliData::PARSE_WORD => $this->parseWord(),
                SqliData::PARSE_VAR => $this->parseVar(),
                SqliData::PARSE_NUMBER => $this->parseNumber(),
                SqliData::PARSE_TICK => $this->parseTick(),
                SqliData::PARSE_USTRING => $this->parseUstring(),
                SqliData::PARSE_QSTRING => $this->parseQstringCore(0),
                SqliData::PARSE_NQSTRING => $this->parseNqstring(),
                SqliData::PARSE_XSTRING => $this->parseXstring(),
                SqliData::PARSE_BSTRING => $this->parseBstring(),
                SqliData::PARSE_ESTRING => $this->parseEstring(),
                SqliData::PARSE_BWORD => $this->parseBword(),
                SqliData::PARSE_MONEY => $this->parseMoney(),
            };

            if ($current->type !== self::CHAR_NULL) {
                $this->statsTokens += 1;
                return true;
            }
        }
        return false;
    }

    /**
     * Tokenizes and folds the input, up to 5 tokens
     * (C: libinjection_sqli_fold). Returns the number of tokens.
     */
    public function fold(): int
    {
        $tv = $this->tokenvec;
        $lastComment = new Token();

        // position where the NEXT token goes
        $pos = 0;
        // number of tokens already folded or processed
        $left = 0;
        $more = true;

        // skip all initial comments, left parens and unary operators
        $this->current = $tv[0];
        while ($more) {
            $more = $this->tokenize();
            $t = $this->current->type;
            if (
                !($t === self::TYPE_COMMENT || $t === self::TYPE_LEFTPARENS
                || $t === self::TYPE_SQLTYPE || self::isUnaryOp($this->current))
            ) {
                break;
            }
        }

        if (!$more) {
            // input was only comments, unary operators or '('
            return 0;
        }
        $pos += 1;

        while (true) {
            // with the maximum number of tokens, handle special 5-token cases
            if ($pos >= self::MAX_TOKENS) {
                $t0 = $tv[0]->type;
                $t1 = $tv[1]->type;
                $t2 = $tv[2]->type;
                $t3 = $tv[3]->type;
                $t4 = $tv[4]->type;
                if (
                    ($t0 === self::TYPE_NUMBER
                        && ($t1 === self::TYPE_OPERATOR || $t1 === self::TYPE_COMMA)
                        && $t2 === self::TYPE_LEFTPARENS
                        && $t3 === self::TYPE_NUMBER
                        && $t4 === self::TYPE_RIGHTPARENS)
                    || ($t0 === self::TYPE_BAREWORD
                        && $t1 === self::TYPE_OPERATOR
                        && $t2 === self::TYPE_LEFTPARENS
                        && ($t3 === self::TYPE_BAREWORD || $t3 === self::TYPE_NUMBER)
                        && $t4 === self::TYPE_RIGHTPARENS)
                    || ($t0 === self::TYPE_NUMBER
                        && $t1 === self::TYPE_RIGHTPARENS
                        && $t2 === self::TYPE_COMMA
                        && $t3 === self::TYPE_LEFTPARENS
                        && $t4 === self::TYPE_NUMBER)
                    || ($t0 === self::TYPE_BAREWORD
                        && $t1 === self::TYPE_RIGHTPARENS
                        && $t2 === self::TYPE_OPERATOR
                        && $t3 === self::TYPE_LEFTPARENS
                        && $t4 === self::TYPE_BAREWORD)
                ) {
                    if ($pos > self::MAX_TOKENS) {
                        $tv[1]->copyFrom($tv[self::MAX_TOKENS]);
                        $pos = 2;
                        $left = 0;
                    } else {
                        $pos = 1;
                        $left = 0;
                    }
                }
            }

            if (!$more || $left >= self::MAX_TOKENS) {
                $left = $pos;
                break;
            }

            // get up to two tokens
            while ($more && $pos <= self::MAX_TOKENS && ($pos - $left) < 2) {
                $this->current = $tv[$pos];
                $more = $this->tokenize();
                if ($more) {
                    if ($this->current->type === self::TYPE_COMMENT) {
                        $lastComment->copyFrom($this->current);
                    } else {
                        $lastComment->type = self::CHAR_NULL;
                        $pos += 1;
                    }
                }
            }

            // did we get 2 tokens? if not then we are done
            if ($pos - $left < 2) {
                $left = $pos;
                continue;
            }

            $a = $tv[$left];
            $b = $tv[$left + 1];
            $ta = $a->type;
            $tb = $b->type;

            if ($ta === self::TYPE_STRING && $tb === self::TYPE_STRING) {
                // "foo" "bar" is valid SQL: ignore the second string
                $pos -= 1;
                $this->statsFolds += 1;
                continue;
            } elseif ($ta === self::TYPE_SEMICOLON && $tb === self::TYPE_SEMICOLON) {
                // fold away repeated semicolons
                $pos -= 1;
                $this->statsFolds += 1;
                continue;
            } elseif (
                ($ta === self::TYPE_OPERATOR || $ta === self::TYPE_LOGIC_OPERATOR)
                && (self::isUnaryOp($b) || $tb === self::TYPE_SQLTYPE)
            ) {
                $pos -= 1;
                $this->statsFolds += 1;
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_LEFTPARENS && self::isUnaryOp($b)) {
                $pos -= 1;
                $this->statsFolds += 1;
                if ($left > 0) {
                    $left -= 1;
                }
                continue;
            } elseif ($this->syntaxMergeWords($a, $b)) {
                $pos -= 1;
                $this->statsFolds += 1;
                if ($left > 0) {
                    $left -= 1;
                }
                continue;
            } elseif (
                $ta === self::TYPE_SEMICOLON && $tb === self::TYPE_FUNCTION
                && (($v0 = $b->val[0] ?? "\0") === 'I' || $v0 === 'i')
                && (($v1 = $b->val[1] ?? "\0") === 'F' || $v1 === 'f')
            ) {
                // IF after a semicolon is Transact-SQL control flow, not a function
                $b->type = self::TYPE_TSQL;
                continue;
            } elseif (
                ($ta === self::TYPE_BAREWORD || $ta === self::TYPE_VARIABLE)
                && $tb === self::TYPE_LEFTPARENS
                && isset(self::FUNCTION_LIKE_WORDS[self::upper($a->val)])
            ) {
                // words that act as functions when followed by '('
                $a->type = self::TYPE_FUNCTION;
                continue;
            } elseif ($ta === self::TYPE_KEYWORD && (($u = self::upper($a->val)) === 'IN' || $u === 'NOT IN')) {
                // IN ( ... is an operator, otherwise it is nothing
                $a->type = $tb === self::TYPE_LEFTPARENS ? self::TYPE_OPERATOR : self::TYPE_BAREWORD;
                continue;
            } elseif ($ta === self::TYPE_OPERATOR && (($u = self::upper($a->val)) === 'LIKE' || $u === 'NOT LIKE')) {
                if ($tb === self::TYPE_LEFTPARENS) {
                    $prev = $left > 0 ? $tv[$left - 1]->type : null;
                    if (
                        !($prev === self::TYPE_NUMBER || $prev === self::TYPE_STRING
                        || $prev === self::TYPE_BAREWORD || $prev === self::TYPE_VARIABLE
                        || $prev === self::TYPE_RIGHTPARENS)
                    ) {
                        // SELECT LIKE(... : it's a function
                        $a->type = self::TYPE_FUNCTION;
                    }
                }
            } elseif (
                $ta === self::TYPE_SQLTYPE
                && ($tb === self::TYPE_BAREWORD || $tb === self::TYPE_NUMBER
                    || $tb === self::TYPE_SQLTYPE || $tb === self::TYPE_LEFTPARENS
                    || $tb === self::TYPE_FUNCTION || $tb === self::TYPE_VARIABLE
                    || $tb === self::TYPE_STRING)
            ) {
                $a->copyFrom($b);
                $pos -= 1;
                $this->statsFolds += 1;
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_COLLATE && $tb === self::TYPE_BAREWORD) {
                // too many collation types: a bareword with "_" is a SQL type
                if (str_contains(self::cstr($b->val), '_')) {
                    $b->type = self::TYPE_SQLTYPE;
                    $left = 0;
                }
            } elseif ($ta === self::TYPE_BACKSLASH) {
                if (self::isArithmeticOp($b)) {
                    // T-SQL parses '\%1' as '0 % 1'
                    $a->type = self::TYPE_NUMBER;
                } else {
                    // T-SQL parses \1 as 1: ignore the backslash
                    $a->copyFrom($b);
                    $pos -= 1;
                    $this->statsFolds += 1;
                }
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_LEFTPARENS && $tb === self::TYPE_LEFTPARENS) {
                $pos -= 1;
                $left = 0;
                $this->statsFolds += 1;
                continue;
            } elseif ($ta === self::TYPE_RIGHTPARENS && $tb === self::TYPE_RIGHTPARENS) {
                $pos -= 1;
                $left = 0;
                $this->statsFolds += 1;
                continue;
            } elseif ($ta === self::TYPE_LEFTBRACE && $tb === self::TYPE_BAREWORD) {
                // MySQL's { ``.``.id } is so rare it is simply banned
                if ($b->len === 0) {
                    $b->type = self::TYPE_EVIL;
                    return $left + 2;
                }
                // ODBC/MySQL {foo expr} --> expr: strip the "{ foo" part
                $left = 0;
                $pos -= 2;
                $this->statsFolds += 2;
                continue;
            } elseif ($tb === self::TYPE_RIGHTBRACE) {
                $pos -= 1;
                $left = 0;
                $this->statsFolds += 1;
                continue;
            }

            // no two-token fold matched: get one more token
            while ($more && $pos <= self::MAX_TOKENS && $pos - $left < 3) {
                $this->current = $tv[$pos];
                $more = $this->tokenize();
                if ($more) {
                    if ($this->current->type === self::TYPE_COMMENT) {
                        $lastComment->copyFrom($this->current);
                    } else {
                        $lastComment->type = self::CHAR_NULL;
                        $pos += 1;
                    }
                }
            }

            // do we have three tokens? if not then we are done
            if ($pos - $left < 3) {
                $left = $pos;
                continue;
            }

            // three-token folding
            $a = $tv[$left];
            $b = $tv[$left + 1];
            $c = $tv[$left + 2];
            $ta = $a->type;
            $tb = $b->type;
            $tc = $c->type;

            if ($ta === self::TYPE_NUMBER && $tb === self::TYPE_OPERATOR && $tc === self::TYPE_NUMBER) {
                $pos -= 2;
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_OPERATOR && $tb !== self::TYPE_LEFTPARENS && $tc === self::TYPE_OPERATOR) {
                $left = 0;
                $pos -= 2;
                continue;
            } elseif ($ta === self::TYPE_LOGIC_OPERATOR && $tc === self::TYPE_LOGIC_OPERATOR) {
                $pos -= 2;
                $left = 0;
                continue;
            } elseif (
                $ta === self::TYPE_VARIABLE && $tb === self::TYPE_OPERATOR
                && ($tc === self::TYPE_VARIABLE || $tc === self::TYPE_NUMBER || $tc === self::TYPE_BAREWORD)
            ) {
                $pos -= 2;
                $left = 0;
                continue;
            } elseif (
                ($ta === self::TYPE_BAREWORD || $ta === self::TYPE_NUMBER) && $tb === self::TYPE_OPERATOR
                && ($tc === self::TYPE_NUMBER || $tc === self::TYPE_BAREWORD)
            ) {
                $pos -= 2;
                $left = 0;
                continue;
            } elseif (
                ($ta === self::TYPE_BAREWORD || $ta === self::TYPE_NUMBER
                    || $ta === self::TYPE_VARIABLE || $ta === self::TYPE_STRING)
                && $tb === self::TYPE_OPERATOR && self::cstr($b->val) === '::'
                && $tc === self::TYPE_SQLTYPE
            ) {
                $pos -= 2;
                $left = 0;
                $this->statsFolds += 2;
                continue;
            } elseif (
                ($ta === self::TYPE_BAREWORD || $ta === self::TYPE_NUMBER
                    || $ta === self::TYPE_STRING || $ta === self::TYPE_VARIABLE)
                && $tb === self::TYPE_COMMA
                && ($tc === self::TYPE_NUMBER || $tc === self::TYPE_BAREWORD
                    || $tc === self::TYPE_STRING || $tc === self::TYPE_VARIABLE)
            ) {
                $pos -= 2;
                $left = 0;
                continue;
            } elseif (
                ($ta === self::TYPE_EXPRESSION || $ta === self::TYPE_GROUP || $ta === self::TYPE_COMMA)
                && self::isUnaryOp($b) && $tc === self::TYPE_LEFTPARENS
            ) {
                // SELECT + (, LIMIT + ( : remove the unary operator
                $b->copyFrom($c);
                $pos -= 1;
                $left = 0;
                continue;
            } elseif (
                ($ta === self::TYPE_KEYWORD || $ta === self::TYPE_EXPRESSION || $ta === self::TYPE_GROUP)
                && self::isUnaryOp($b)
                && ($tc === self::TYPE_NUMBER || $tc === self::TYPE_BAREWORD || $tc === self::TYPE_VARIABLE
                    || $tc === self::TYPE_STRING || $tc === self::TYPE_FUNCTION)
            ) {
                // select - 1 : remove the unary operator
                $b->copyFrom($c);
                $pos -= 1;
                $left = 0;
                continue;
            } elseif (
                $ta === self::TYPE_COMMA && self::isUnaryOp($b)
                && ($tc === self::TYPE_NUMBER || $tc === self::TYPE_BAREWORD
                    || $tc === self::TYPE_VARIABLE || $tc === self::TYPE_STRING)
            ) {
                // ", -1" --> ",1", then back up to fold "1,1" --> "1"
                $b->copyFrom($c);
                $left = 0;
                $pos -= 3;
                continue;
            } elseif ($ta === self::TYPE_COMMA && self::isUnaryOp($b) && $tc === self::TYPE_FUNCTION) {
                // 1,-sin(1) --> 1,sin(1)
                $b->copyFrom($c);
                $pos -= 1;
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_BAREWORD && $tb === self::TYPE_DOT && $tc === self::TYPE_BAREWORD) {
                // databasename.table: ignore the '.n'
                $pos -= 2;
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_EXPRESSION && $tb === self::TYPE_DOT && $tc === self::TYPE_BAREWORD) {
                // select . `foo` --> select `foo`
                $b->copyFrom($c);
                $pos -= 1;
                $left = 0;
                continue;
            } elseif ($ta === self::TYPE_FUNCTION && $tb === self::TYPE_LEFTPARENS && $tc !== self::TYPE_RIGHTPARENS) {
                // USER() takes no arguments: USER(foo) is not the function
                if (self::upper($a->val) === 'USER') {
                    $a->type = self::TYPE_BAREWORD;
                }
            }

            // no folding: the left-most token is final
            $left += 1;
        }

        // with 4 or fewer tokens and a trailing comment, add the comment back
        if ($left < self::MAX_TOKENS && $lastComment->type === self::TYPE_COMMENT) {
            $tv[$left]->copyFrom($lastComment);
            $left += 1;
        }

        // a 6th token is sometimes read to decide the type of the 5th
        if ($left > self::MAX_TOKENS) {
            $left = self::MAX_TOKENS;
        }

        return $left;
    }

    /**
     * TSQL and MySQL words that are functions when followed by '('.
     */
    private const FUNCTION_LIKE_WORDS = [
        'USER_ID' => true, 'USER_NAME' => true, 'DATABASE' => true, 'PASSWORD' => true,
        'USER' => true, 'CURRENT_USER' => true, 'CURRENT_DATE' => true, 'CURRENT_TIME' => true,
        'CURRENT_TIMESTAMP' => true, 'LOCALTIME' => true, 'LOCALTIMESTAMP' => true,
    ];

    // ---------------------------------------------------------------------
    // Fingerprint checks
    // ---------------------------------------------------------------------

    private function reparseAsMysql(): bool
    {
        return $this->statsCommentDdx !== 0 || $this->statsCommentHash !== 0;
    }

    /**
     * Is the fingerprint a known SQLi pattern? (C: libinjection_sqli_blacklist)
     */
    private function blacklist(): bool
    {
        if ($this->fingerprint === '') {
            return false;
        }
        // v0 to v1 fingerprint: prefix '0' and upper-case
        return (SqliData::KEYWORDS['0' . self::upper($this->fingerprint)] ?? self::CHAR_NULL)
            === self::TYPE_FINGERPRINT;
    }

    /**
     * Extra analysis on a fingerprint match to reduce false positives.
     * Returns true if SQLi (C: libinjection_sqli_not_whitelist).
     */
    private function notWhitelist(): bool
    {
        $fp = $this->fingerprint;
        $tlen = strlen($fp);
        $tv = $this->tokenvec;

        if ($tlen > 1 && $fp[$tlen - 1] === self::TYPE_COMMENT) {
            // 'sp_password' in a trailing comment hides the query from MS SQL audit logs
            if (str_contains($this->s, 'sp_password')) {
                return true;
            }
        }

        switch ($tlen) {
            case 2:
                // "very small SQLi", hard to tell from normal input
                if ($fp[1] === self::TYPE_UNION) {
                    // "1 union" alone is likely benign; flag it only with folding or comments
                    return $this->statsTokens !== 2;
                }

                $v1 = self::cstr($tv[1]->val);

                // if the comment is '#', ignore: too many false positives
                if (($v1[0] ?? self::CHAR_NULL) === '#') {
                    return false;
                }

                // for 'nc', only '/*' comments are SQL; '--' and '#' are not
                if (
                    $tv[0]->type === self::TYPE_BAREWORD && $tv[1]->type === self::TYPE_COMMENT
                    && ($v1[0] ?? self::CHAR_NULL) !== '/'
                ) {
                    return false;
                }

                // '1c' ending with '/*' is SQLi
                if (
                    $tv[0]->type === self::TYPE_NUMBER && $tv[1]->type === self::TYPE_COMMENT
                    && ($v1[0] ?? self::CHAR_NULL) === '/'
                ) {
                    return true;
                }

                // base64-like values such as 1234-ABCDEF-- also give '1c':
                // require the number to be followed by space, '/*' or '--'.
                // As in C, the check indexes the original input by token length.
                if ($tv[0]->type === self::TYPE_NUMBER && $tv[1]->type === self::TYPE_COMMENT) {
                    if ($this->statsTokens > 2) {
                        // folding is going on: highly likely SQLi
                        return true;
                    }
                    $i = $tv[0]->len;
                    $ch = $this->byteAt($i);
                    $o = ord($ch);
                    if ($o <= 32 || $o >= 128) {
                        // whitespace (signed char: bytes >= 0x80 are negative)
                        return true;
                    }
                    if ($ch === '/' && $this->byteAt($i + 1) === '*') {
                        return true;
                    }
                    if ($ch === '-' && $this->byteAt($i + 1) === '-') {
                        return true;
                    }
                    return false;
                }

                // only flag '--' if the input ends with it: 1-- but not 1-- foo
                if ($tv[1]->len > 2 && ($v1[0] ?? self::CHAR_NULL) === '-') {
                    return false;
                }
                break;

            case 3:
                if ($fp === 'sos' || $fp === 's&s') {
                    // ...foo' + 'bar...: no opening quote, no closing quote
                    if (
                        $tv[0]->strOpen === self::CHAR_NULL && $tv[2]->strClose === self::CHAR_NULL
                        && $tv[0]->strClose === $tv[2]->strOpen
                    ) {
                        return true;
                    }
                    return false;
                } elseif ($fp === 's&n' || $fp === 'n&1' || $fp === '1&1' || $fp === '1&v' || $fp === '1&s') {
                    // 'sexy and 17' is not SQLi, 'sexy and 17<18' is
                    if ($this->statsTokens === 3) {
                        return false;
                    }
                } elseif ($tv[1]->type === self::TYPE_KEYWORD) {
                    // only INTO OUTFILE / INTO DUMPFILE (MySQL) is SQLi
                    if ($tv[1]->len < 5 || self::upper(substr($tv[1]->val, 0, 4)) !== 'INTO') {
                        return false;
                    }
                }
                break;
        }

        return true;
    }

    // ---------------------------------------------------------------------
    // Token helpers
    // ---------------------------------------------------------------------

    /**
     * C: st_assign(). The token text is the input from $pos, truncated
     * to TOKEN_SIZE - 1 bytes.
     */
    private function stAssign(Token $st, string $type, int $pos, int $len): void
    {
        $last = $len < self::TOKEN_SIZE ? $len : self::TOKEN_SIZE - 1;
        $st->type = $type;
        $st->pos = $pos;
        $st->len = $last;
        $st->val = $last > 0 ? substr($this->s, $pos, $last) : '';
    }

    /**
     * C: st_assign_char().
     */
    private static function stAssignChar(Token $st, string $type, int $pos, string $value): void
    {
        $st->type = $type;
        $st->pos = $pos;
        $st->len = 1;
        $st->val = $value;
    }

    private static function isArithmeticOp(Token $st): bool
    {
        if ($st->type !== self::TYPE_OPERATOR || $st->len !== 1) {
            return false;
        }
        $ch = $st->val;
        return $ch === '*' || $ch === '/' || $ch === '-' || $ch === '+' || $ch === '%';
    }

    private static function isUnaryOp(Token $st): bool
    {
        if ($st->type !== self::TYPE_OPERATOR) {
            return false;
        }
        $str = $st->val;
        switch ($st->len) {
            case 1:
                return $str === '+' || $str === '-' || $str === '!' || $str === '~';
            case 2:
                return $str === '!!';
            case 3:
                return self::upper($str) === 'NOT';
            default:
                return false;
        }
    }

    /**
     * Merges two tokens into a compound phrase such as "UNION ALL" if the
     * result is a known word (C: syntax_merge_words).
     */
    private function syntaxMergeWords(Token $a, Token $b): bool
    {
        $ta = $a->type;
        if (
            !($ta === self::TYPE_KEYWORD || $ta === self::TYPE_BAREWORD || $ta === self::TYPE_OPERATOR
            || $ta === self::TYPE_UNION || $ta === self::TYPE_FUNCTION || $ta === self::TYPE_EXPRESSION
            || $ta === self::TYPE_TSQL || $ta === self::TYPE_SQLTYPE)
        ) {
            return false;
        }
        $tb = $b->type;
        if (
            !($tb === self::TYPE_KEYWORD || $tb === self::TYPE_BAREWORD || $tb === self::TYPE_OPERATOR
            || $tb === self::TYPE_UNION || $tb === self::TYPE_FUNCTION || $tb === self::TYPE_EXPRESSION
            || $tb === self::TYPE_TSQL || $tb === self::TYPE_SQLTYPE || $tb === self::TYPE_LOGIC_OPERATOR)
        ) {
            return false;
        }

        $sz3 = $a->len + $b->len + 1;
        if ($sz3 >= self::TOKEN_SIZE) {
            return false;
        }
        $tmp = $a->val . ' ' . $b->val;
        $ch = self::lookupWord($tmp);
        if ($ch === self::CHAR_NULL) {
            return false;
        }
        $a->type = $ch;
        $a->len = $sz3;
        $a->val = $tmp;
        return true;
    }

    /**
     * Keyword lookup: an ASCII case-insensitive exact match
     * (C: bsearch_keyword_type over sql_keywords).
     */
    private static function lookupWord(string $word): string
    {
        return SqliData::KEYWORDS[self::upper($word)] ?? self::CHAR_NULL;
    }

    /** Upper-cases ASCII a-z only, independent of the locale. */
    private static function upper(string $s): string
    {
        return strtr($s, self::LOWER, self::UPPER);
    }

    /** The C-string view of a buffer: everything before the first NUL. */
    private static function cstr(string $s): string
    {
        $z = strpos($s, "\0");
        return $z === false ? $s : substr($s, 0, $z);
    }

    /** Input byte, or NUL past the end (C callers pass NUL-terminated input). */
    private function byteAt(int $i): string
    {
        return $i < $this->slen ? $this->s[$i] : "\0";
    }

    // ---------------------------------------------------------------------
    // Parsers: each reads from $this->pos and returns the next position
    // ---------------------------------------------------------------------

    private function parseOperator1(): int
    {
        $pos = $this->pos;
        self::stAssignChar($this->current, self::TYPE_OPERATOR, $pos, $this->s[$pos]);
        return $pos + 1;
    }

    private function parseOther(): int
    {
        $pos = $this->pos;
        self::stAssignChar($this->current, self::TYPE_UNKNOWN, $pos, $this->s[$pos]);
        return $pos + 1;
    }

    private function parseChar(): int
    {
        $pos = $this->pos;
        $ch = $this->s[$pos];
        self::stAssignChar($this->current, $ch, $pos, $ch);
        return $pos + 1;
    }

    private function parseEolComment(): int
    {
        $pos = $this->pos;
        $endpos = strpos($this->s, "\n", $pos);
        if ($endpos === false) {
            $this->stAssign($this->current, self::TYPE_COMMENT, $pos, $this->slen - $pos);
            return $this->slen;
        }
        $this->stAssign($this->current, self::TYPE_COMMENT, $pos, $endpos - $pos);
        return $endpos + 1;
    }

    /**
     * '#' is an operator in ANSI mode and an end-of-line comment in MySQL mode.
     */
    private function parseHash(): int
    {
        $this->statsCommentHash += 1;
        if (($this->flags & self::FLAG_SQL_MYSQL) !== 0) {
            $this->statsCommentHash += 1;
            return $this->parseEolComment();
        }
        self::stAssignChar($this->current, self::TYPE_OPERATOR, $this->pos, '#');
        return $this->pos + 1;
    }

    private function parseDash(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;

        // --[white] and --[EOF] are comments everywhere; --[notwhite] is a
        // comment in ANSI SQL and two unary operators in MySQL
        if ($pos + 2 < $slen && $s[$pos + 1] === '-' && isset(self::IS_WHITE[$s[$pos + 2]])) {
            return $this->parseEolComment();
        } elseif ($pos + 2 === $slen && $s[$pos + 1] === '-') {
            return $this->parseEolComment();
        } elseif ($pos + 1 < $slen && $s[$pos + 1] === '-' && ($this->flags & self::FLAG_SQL_ANSI) !== 0) {
            $this->statsCommentDdx += 1;
            return $this->parseEolComment();
        }
        self::stAssignChar($this->current, self::TYPE_OPERATOR, $pos, '-');
        return $pos + 1;
    }

    private function parseSlash(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;
        $pos1 = $pos + 1;
        if ($pos1 === $slen || $s[$pos1] !== '*') {
            return $this->parseOperator1();
        }

        // skip over the initial '/*'
        $ptr = strpos($s, '*/', $pos + 2);
        $clen = $ptr === false ? $slen - $pos : $ptr + 2 - $pos;

        // a nested '/*' (PostgreSQL nests comments) or a MySQL '/*!'
        // conditional comment cannot be parsed reliably: ban it
        $ctype = self::TYPE_COMMENT;
        if ($ptr !== false && ($nested = strpos($s, '/*', $pos + 2)) !== false && $nested <= $ptr - 1) {
            $ctype = self::TYPE_EVIL;
        } elseif ($pos + 2 < $slen && $s[$pos + 2] === '!') {
            $ctype = self::TYPE_EVIL;
        }

        $this->stAssign($this->current, $ctype, $pos, $clen);
        return $pos + $clen;
    }

    private function parseBackslash(): int
    {
        $pos = $this->pos;
        // MySQL alias for NULL: "\N" (capital N only)
        if ($pos + 1 < $this->slen && $this->s[$pos + 1] === 'N') {
            $this->stAssign($this->current, self::TYPE_NUMBER, $pos, 2);
            return $pos + 2;
        }
        self::stAssignChar($this->current, self::TYPE_BACKSLASH, $pos, $this->s[$pos]);
        return $pos + 1;
    }

    private function parseOperator2(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;

        if ($pos + 1 >= $slen) {
            return $this->parseOperator1();
        }

        if ($pos + 2 < $slen && $s[$pos] === '<' && $s[$pos + 1] === '=' && $s[$pos + 2] === '>') {
            // special 3-character operator
            $this->stAssign($this->current, self::TYPE_OPERATOR, $pos, 3);
            return $pos + 3;
        }

        $ch = self::lookupWord(substr($s, $pos, 2));
        if ($ch !== self::CHAR_NULL) {
            $this->stAssign($this->current, $ch, $pos, 2);
            return $pos + 2;
        }

        if ($s[$pos] === ':') {
            // ':' is not an operator
            $this->stAssign($this->current, self::TYPE_COLON, $pos, 1);
            return $pos + 1;
        }
        return $this->parseOperator1();
    }

    /**
     * C: is_backslash_escaped(). True if an odd number of backslashes ends
     * at $end (scanning back no further than $start).
     */
    private function isBackslashEscaped(int $end, int $start): bool
    {
        $s = $this->s;
        $ptr = $end;
        while ($ptr >= $start && $s[$ptr] === '\\') {
            --$ptr;
        }
        return (($end - $ptr) & 1) === 1;
    }

    /**
     * Reads a string up to an unescaped $delim. $offset skips the opening
     * quote (1), or 0 when the quote is only assumed (quote contexts).
     */
    private function parseStringCore(int $pos, Token $st, string $delim, int $offset): int
    {
        $s = $this->s;
        $len = $this->slen;
        $start = $pos + $offset;

        $qpos = strpos($s, $delim, $start);

        $st->strOpen = $offset > 0 ? $delim : self::CHAR_NULL;

        while (true) {
            if ($qpos === false) {
                // string ended with no trailing quote
                $this->stAssign($st, self::TYPE_STRING, $start, $len - $start);
                $st->strClose = self::CHAR_NULL;
                return $len;
            } elseif ($this->isBackslashEscaped($qpos - 1, $start)) {
                // escaped quote: keep going
                $qpos = strpos($s, $delim, $qpos + 1);
                continue;
            } elseif ($qpos + 1 < $len && $s[$qpos + 1] === $s[$qpos]) {
                // doubled quote: keep going
                $qpos = strpos($s, $delim, $qpos + 2);
                continue;
            }
            // normal string
            $this->stAssign($st, self::TYPE_STRING, $start, $qpos - $start);
            $st->strClose = $delim;
            return $qpos + 1;
        }
    }

    /** First character is ' or ". */
    private function parseString(): int
    {
        return $this->parseStringCore($this->pos, $this->current, $this->s[$this->pos], 1);
    }

    /**
     * N'...' or n'...' (MySQL national character set), E'...' (PostgreSQL).
     */
    private function parseEstring(): int
    {
        $pos = $this->pos;
        if ($pos + 2 >= $this->slen || $this->s[$pos + 1] !== self::CHAR_SINGLE) {
            return $this->parseWord();
        }
        return $this->parseStringCore($pos, $this->current, self::CHAR_SINGLE, 2);
    }

    /** U&'...' (Unicode string). */
    private function parseUstring(): int
    {
        $s = $this->s;
        $pos = $this->pos;
        if ($pos + 2 < $this->slen && $s[$pos + 1] === '&' && $s[$pos + 2] === "'") {
            $this->pos += 2;
            $pos = $this->parseString();
            $this->current->strOpen = 'u';
            if ($this->current->strClose === "'") {
                $this->current->strClose = 'u';
            }
            return $pos;
        }
        return $this->parseWord();
    }

    /** Oracle's q'[...]' strings. */
    private function parseQstringCore(int $offset): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos + $offset;

        if (
            $pos >= $slen || ($s[$pos] !== 'q' && $s[$pos] !== 'Q')
            || $pos + 2 >= $slen || $s[$pos + 1] !== "'"
        ) {
            return $this->parseWord();
        }

        $ch = $s[$pos + 2];
        $o = ord($ch);
        // signed char: bytes >= 0x80 are below 33 too
        if ($o < 33 || $o >= 128) {
            return $this->parseWord();
        }
        switch ($ch) {
            case '(':
                $ch = ')';
                break;
            case '[':
                $ch = ']';
                break;
            case '{':
                $ch = '}';
                break;
            case '<':
                $ch = '>';
                break;
        }

        $strend = strpos($s, $ch . "'", $pos + 3);
        $cur = $this->current;
        if ($strend === false) {
            $this->stAssign($cur, self::TYPE_STRING, $pos + 3, $slen - $pos - 3);
            $cur->strOpen = 'q';
            $cur->strClose = self::CHAR_NULL;
            return $slen;
        }
        $this->stAssign($cur, self::TYPE_STRING, $pos + 3, $strend - $pos - 3);
        $cur->strOpen = 'q';
        $cur->strClose = 'q';
        return $strend + 2;
    }

    /** MySQL's N'...' or Oracle's nq'...'. */
    private function parseNqstring(): int
    {
        $pos = $this->pos;
        if ($pos + 2 < $this->slen && $this->s[$pos + 1] === self::CHAR_SINGLE) {
            return $this->parseEstring();
        }
        return $this->parseQstringCore(1);
    }

    /** Binary literal: [bB]'[01]*'. */
    private function parseBstring(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;

        if ($pos + 2 >= $slen || $s[$pos + 1] !== "'") {
            return $this->parseWord();
        }
        $wlen = strspn($s, self::BIN_DIGITS, $pos + 2);
        if ($pos + 2 + $wlen >= $slen || $s[$pos + 2 + $wlen] !== "'") {
            return $this->parseWord();
        }
        $this->stAssign($this->current, self::TYPE_NUMBER, $pos, $wlen + 3);
        return $pos + 2 + $wlen + 1;
    }

    /** Hex literal: [xX]'[0-9A-Fa-f]*'. */
    private function parseXstring(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;

        if ($pos + 2 >= $slen || $s[$pos + 1] !== "'") {
            return $this->parseWord();
        }
        $wlen = strspn($s, self::HEX_DIGITS, $pos + 2);
        if ($pos + 2 + $wlen >= $slen || $s[$pos + 2 + $wlen] !== "'") {
            return $this->parseWord();
        }
        $this->stAssign($this->current, self::TYPE_NUMBER, $pos, $wlen + 3);
        return $pos + 2 + $wlen + 1;
    }

    /** MS SQL Server [bracket words]. */
    private function parseBword(): int
    {
        $pos = $this->pos;
        $endptr = strpos($this->s, ']', $pos);
        if ($endptr === false) {
            $this->stAssign($this->current, self::TYPE_BAREWORD, $pos, $this->slen - $pos);
            return $this->slen;
        }
        $this->stAssign($this->current, self::TYPE_BAREWORD, $pos, $endptr - $pos + 1);
        return $endptr + 1;
    }

    private function parseWord(): int
    {
        $pos = $this->pos;
        $cur = $this->current;
        $wlen = strcspn($this->s, self::WORD_STOP, $pos);

        $this->stAssign($cur, self::TYPE_BAREWORD, $pos, $wlen);

        // for "." and "`" inside the word, see if what is before is a keyword
        $val = $cur->val;
        $vlen = $cur->len;
        for ($i = strcspn($val, '.`'); $i < $vlen; $i += 1 + strcspn($val, '.`', $i + 1)) {
            $ch = self::lookupWord(substr($val, 0, $i));
            if ($ch !== self::CHAR_NULL && $ch !== self::TYPE_BAREWORD) {
                // something like "SELECT.1" or SELECT`column`
                $cur->clear();
                $this->stAssign($cur, $ch, $pos, $i);
                return $pos + $i;
            }
        }

        // normal lookup of the word, including any '.'
        if ($wlen < self::TOKEN_SIZE) {
            $ch = self::lookupWord($val);
            $cur->type = $ch === self::CHAR_NULL ? self::TYPE_BAREWORD : $ch;
        }
        return $pos + $wlen;
    }

    /** MySQL backticks: a cross between a string and a bare word. */
    private function parseTick(): int
    {
        $cur = $this->current;
        $pos = $this->parseStringCore($this->pos, $cur, self::CHAR_TICK, 1);

        // a function name stays a function; anything else is a bare word
        $cur->type = self::lookupWord($cur->val) === self::TYPE_FUNCTION
            ? self::TYPE_FUNCTION : self::TYPE_BAREWORD;
        return $pos;
    }

    private function parseVar(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $cur = $this->current;
        $pos = $this->pos + 1;

        // skip an optional second '@'
        if ($pos < $slen && $s[$pos] === '@') {
            $pos += 1;
            $cur->count = 2;
        } else {
            $cur->count = 1;
        }

        // MySQL allows @@`version` and @'...'
        if ($pos < $slen) {
            if ($s[$pos] === '`') {
                $this->pos = $pos;
                $pos = $this->parseTick();
                $cur->type = self::TYPE_VARIABLE;
                return $pos;
            } elseif ($s[$pos] === self::CHAR_SINGLE || $s[$pos] === self::CHAR_DOUBLE) {
                $this->pos = $pos;
                $pos = $this->parseString();
                $cur->type = self::TYPE_VARIABLE;
                return $pos;
            }
        }

        $xlen = strcspn($s, self::VAR_STOP, $pos);
        $this->stAssign($cur, self::TYPE_VARIABLE, $pos, $xlen);
        return $pos + $xlen;
    }

    private function parseMoney(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;
        $cur = $this->current;

        if ($pos + 1 === $slen) {
            // end of line
            self::stAssignChar($cur, self::TYPE_BAREWORD, $pos, '$');
            return $slen;
        }

        // $1,000.00 or $1.000,00 (also parses $....,,,111)
        $xlen = strspn($s, self::MONEY_CHARS, $pos + 1);
        if ($xlen === 0) {
            if ($s[$pos + 1] === '$') {
                // $$ ... $$ : PostgreSQL dollar-quoted string
                $strend = strpos($s, '$$', $pos + 2);
                if ($strend === false) {
                    $this->stAssign($cur, self::TYPE_STRING, $pos + 2, $slen - ($pos + 2));
                    $cur->strOpen = '$';
                    $cur->strClose = self::CHAR_NULL;
                    return $slen;
                }
                $this->stAssign($cur, self::TYPE_STRING, $pos + 2, $strend - ($pos + 2));
                $cur->strOpen = '$';
                $cur->strClose = '$';
                return $strend + 2;
            }

            // maybe a PostgreSQL $tag$ ... $tag$ string
            $xlen = strspn($s, self::MONEY_TAG_CHARS, $pos + 1);
            if ($xlen === 0) {
                // just a '$'
                self::stAssignChar($cur, self::TYPE_BAREWORD, $pos, '$');
                return $pos + 1;
            }
            if ($pos + $xlen + 1 === $slen || $s[$pos + $xlen + 1] !== '$') {
                // not $foobar$, or fell off the edge
                self::stAssignChar($cur, self::TYPE_BAREWORD, $pos, '$');
                return $pos + 1;
            }

            // we have $foobar$: find it again
            $strend = strpos($s, substr($s, $pos, $xlen + 2), $pos + $xlen + 2);
            if ($strend === false) {
                $this->stAssign($cur, self::TYPE_STRING, $pos + $xlen + 2, $slen - $pos - $xlen - 2);
                $cur->strOpen = '$';
                $cur->strClose = self::CHAR_NULL;
                return $slen;
            }
            $this->stAssign($cur, self::TYPE_STRING, $pos + $xlen + 2, $strend - ($pos + $xlen + 2));
            $cur->strOpen = '$';
            $cur->strClose = '$';
            return $strend + $xlen + 2;
        } elseif ($xlen === 1 && $s[$pos + 1] === '.') {
            // "$." is a word
            return $this->parseWord();
        }

        $this->stAssign($cur, self::TYPE_NUMBER, $pos, 1 + $xlen);
        return $pos + 1 + $xlen;
    }

    private function parseNumber(): int
    {
        $s = $this->s;
        $slen = $this->slen;
        $pos = $this->pos;
        $cur = $this->current;

        if ($s[$pos] === '0' && $pos + 1 < $slen) {
            $c = $s[$pos + 1];
            $digits = null;
            if ($c === 'X' || $c === 'x') {
                $digits = self::HEX_DIGITS;
            } elseif ($c === 'B' || $c === 'b') {
                $digits = self::BIN_DIGITS;
            }
            if ($digits !== null) {
                $xlen = strspn($s, $digits, $pos + 2);
                if ($xlen === 0) {
                    $this->stAssign($cur, self::TYPE_BAREWORD, $pos, 2);
                    return $pos + 2;
                }
                $this->stAssign($cur, self::TYPE_NUMBER, $pos, 2 + $xlen);
                return $pos + 2 + $xlen;
            }
        }

        $start = $pos;
        $pos += strspn($s, self::DIGITS, $pos);

        if ($pos < $slen && $s[$pos] === '.') {
            $pos += 1;
            $pos += strspn($s, self::DIGITS, $pos);
            if ($pos - $start === 1) {
                // only a '.'
                self::stAssignChar($cur, self::TYPE_DOT, $start, '.');
                return $pos;
            }
        }

        $haveE = false;
        $haveExp = false;
        if ($pos < $slen && ($s[$pos] === 'E' || $s[$pos] === 'e')) {
            $haveE = true;
            $pos += 1;
            if ($pos < $slen && ($s[$pos] === '+' || $s[$pos] === '-')) {
                $pos += 1;
            }
            $n = strspn($s, self::DIGITS, $pos);
            if ($n > 0) {
                $haveExp = true;
                $pos += $n;
            }
        }

        // Oracle's float/double suffix: 1.2f, 1.2d
        if ($pos < $slen && ($s[$pos] === 'd' || $s[$pos] === 'D' || $s[$pos] === 'f' || $s[$pos] === 'F')) {
            if ($pos + 1 === $slen) {
                // "... 1.2f" at the end
                $pos += 1;
            } elseif (isset(self::IS_WHITE[$s[$pos + 1]]) || $s[$pos + 1] === ';') {
                $pos += 1;
            } elseif ($s[$pos + 1] === 'u' || $s[$pos + 1] === 'U') {
                // makes '1fUNION' parse as '1f UNION'
                $pos += 1;
            }
            // otherwise "123FROM" parses as "123" only
        }

        // "1.e", "10.10E" and ".E" are ignored by MySQL ("1.e(1)" is "(1)"),
        // so they produce no token here either
        if (!($haveE && !$haveExp)) {
            $this->stAssign($cur, self::TYPE_NUMBER, $start, $pos - $start);
        }
        return $pos;
    }
}

<?php

/**
 * Part of libinjection-php, a PHP translation of libinjection
 * (https://github.com/libinjection/libinjection).
 *
 * Translated from src/libinjection_html5.c.
 *
 * Copyright (c) 2012-2016, Nick Galbreath
 * Copyright (c) 2017-2024, libinjection Contributors
 * Copyright (c) 2026, Vested Solutions Group (PHP translation)
 * BSD 3-Clause licence: see LICENSE.
 */

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Xss;

/**
 * A small HTML5 tokenizer, enough to find tags, attributes and comments
 * (C: h5_state_t and libinjection_h5_*).
 *
 * The C version keeps a pointer to the next state function; here the state
 * is an integer and next() dispatches on it. Where C calls one state
 * function from another directly, so does this class.
 *
 * @internal
 */
final class Html5State
{
    // token types (C: enum html5_type)
    public const DATA_TEXT = 0;
    public const TAG_NAME_OPEN = 1;
    public const TAG_NAME_CLOSE = 2;
    public const TAG_NAME_SELFCLOSE = 3;
    public const TAG_DATA = 4;
    public const TAG_CLOSE = 5;
    public const ATTR_NAME = 6;
    public const ATTR_VALUE = 7;
    public const TAG_COMMENT = 8;
    public const DOCTYPE = 9;

    // initial states (C: enum html5_flags)
    public const DATA_STATE = 0;
    public const VALUE_NO_QUOTE = 1;
    public const VALUE_SINGLE_QUOTE = 2;
    public const VALUE_DOUBLE_QUOTE = 3;
    public const VALUE_BACK_QUOTE = 4;

    // return values of next(), as in C
    public const RESULT_TOKEN = 1;
    public const RESULT_DONE = 0;
    public const RESULT_ERROR = -1;

    // states that can be stored between calls
    private const S_NONE = 0;
    private const S_EOF = 1;
    private const S_DATA = 2;
    private const S_TAG_OPEN = 3;
    private const S_TAG_NAME_CLOSE = 4;
    private const S_BEFORE_ATTRIBUTE_NAME = 5;
    private const S_AFTER_ATTRIBUTE_NAME = 6;
    private const S_BEFORE_ATTRIBUTE_VALUE = 7;
    private const S_ATTRIBUTE_VALUE_DOUBLE_QUOTE = 8;
    private const S_ATTRIBUTE_VALUE_SINGLE_QUOTE = 9;
    private const S_ATTRIBUTE_VALUE_BACK_QUOTE = 10;
    private const S_AFTER_ATTRIBUTE_VALUE_QUOTED = 11;
    private const S_SELF_CLOSING_START_TAG = 12;

    private const CHAR_EOF = -1;

    /** h5_is_white(): " \t\n\v\f\r" plus NUL (strchr matches the terminator). */
    private const IS_WHITE = [
        ' ' => true, "\t" => true, "\n" => true, "\x0B" => true, "\x0C" => true, "\r" => true, "\0" => true,
    ];

    /** Bytes h5_skip_white() skips. */
    private const SKIP_WHITE = "\0 \t\n\x0B\x0C\r";

    /** Bytes that end a tag name (NUL does not: it is skipped). */
    private const TAG_NAME_STOP = " \t\n\x0B\x0C\r/>";

    /** Bytes that end an attribute name. */
    private const ATTR_NAME_STOP = " \t\n\x0B\x0C\r\0/=>";

    /** Bytes that end an unquoted attribute value. */
    private const ATTR_VALUE_STOP = " \t\n\x0B\x0C\r\0>";

    public readonly string $s;
    public readonly int $len;
    public int $pos = 0;
    public bool $isClose = false;
    private int $state;

    public int $tokenStart = 0;
    public int $tokenLen = 0;
    public int $tokenType = self::DATA_TEXT;

    public function __construct(string $s, int $flags)
    {
        $this->s = $s;
        $this->len = strlen($s);
        $this->state = match ($flags) {
            self::DATA_STATE => self::S_DATA,
            self::VALUE_NO_QUOTE => self::S_BEFORE_ATTRIBUTE_NAME,
            self::VALUE_SINGLE_QUOTE => self::S_ATTRIBUTE_VALUE_SINGLE_QUOTE,
            self::VALUE_DOUBLE_QUOTE => self::S_ATTRIBUTE_VALUE_DOUBLE_QUOTE,
            self::VALUE_BACK_QUOTE => self::S_ATTRIBUTE_VALUE_BACK_QUOTE,
            default => self::S_NONE,
        };
    }

    /**
     * Reads the next token (C: libinjection_h5_next). Returns 1 with a
     * token, 0 at the end of input, -1 on a parser error.
     */
    public function next(): int
    {
        return match ($this->state) {
            self::S_EOF => self::RESULT_DONE,
            self::S_DATA => $this->stateData(),
            self::S_TAG_OPEN => $this->stateTagOpen(),
            self::S_TAG_NAME_CLOSE => $this->stateTagNameClose(),
            self::S_BEFORE_ATTRIBUTE_NAME => $this->stateBeforeAttributeName(),
            self::S_AFTER_ATTRIBUTE_NAME => $this->stateAfterAttributeName(),
            self::S_BEFORE_ATTRIBUTE_VALUE => $this->stateBeforeAttributeValue(),
            self::S_ATTRIBUTE_VALUE_DOUBLE_QUOTE => $this->stateAttributeValueQuote('"'),
            self::S_ATTRIBUTE_VALUE_SINGLE_QUOTE => $this->stateAttributeValueQuote("'"),
            self::S_ATTRIBUTE_VALUE_BACK_QUOTE => $this->stateAttributeValueQuote('`'),
            self::S_AFTER_ATTRIBUTE_VALUE_QUOTED => $this->stateAfterAttributeValueQuoted(),
            self::S_SELF_CLOSING_START_TAG => $this->stateSelfClosingStartTag(),
            default => self::RESULT_ERROR,
        };
    }

    /** The current token's text. */
    public function token(): string
    {
        return (string) substr($this->s, $this->tokenStart, $this->tokenLen);
    }

    private function setToken(int $type, int $start, int $len): void
    {
        $this->tokenType = $type;
        $this->tokenStart = $start;
        $this->tokenLen = $len;
    }

    private static function isLetter(string $ch): bool
    {
        $o = ord($ch) | 0x20;
        return $o >= 0x61 && $o <= 0x7A;
    }

    /**
     * Skips whitespace and NULs; returns the next byte value or CHAR_EOF.
     */
    private function skipWhite(): int
    {
        $this->pos += strspn($this->s, self::SKIP_WHITE, $this->pos);
        return $this->pos < $this->len ? ord($this->s[$this->pos]) : self::CHAR_EOF;
    }

    private function stateData(): int
    {
        if ($this->len < $this->pos) {
            return self::RESULT_ERROR;
        }
        $idx = strpos($this->s, '<', $this->pos);
        if ($idx === false) {
            $this->setToken(self::DATA_TEXT, $this->pos, $this->len - $this->pos);
            $this->state = self::S_EOF;
            if ($this->tokenLen === 0) {
                return self::RESULT_DONE;
            }
        } else {
            $this->setToken(self::DATA_TEXT, $this->pos, $idx - $this->pos);
            $this->pos = $idx + 1;
            $this->state = self::S_TAG_OPEN;
            if ($this->tokenLen === 0) {
                return $this->stateTagOpen();
            }
        }
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.8 */
    private function stateTagOpen(): int
    {
        if ($this->pos >= $this->len) {
            return self::RESULT_DONE;
        }
        $ch = $this->s[$this->pos];
        if ($ch === '!') {
            $this->pos += 1;
            return $this->stateMarkupDeclarationOpen();
        } elseif ($ch === '/') {
            $this->pos += 1;
            $this->isClose = true;
            return $this->stateEndTagOpen();
        } elseif ($ch === '?') {
            $this->pos += 1;
            return $this->stateBogusComment();
        } elseif ($ch === '%') {
            // not in the spec: comment format used by IE <= 9 and Safari < 4.0.3
            $this->pos += 1;
            return $this->stateBogusComment2();
        } elseif (self::isLetter($ch)) {
            return $this->stateTagName();
        } elseif ($ch === "\0") {
            // IE-ism: NUL characters are ignored
            return $this->stateTagName();
        }
        // user input mistake in configuring state
        if ($this->pos === 0) {
            return $this->stateData();
        }
        $this->setToken(self::DATA_TEXT, $this->pos - 1, 1);
        $this->state = self::S_DATA;
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.9 */
    private function stateEndTagOpen(): int
    {
        if ($this->pos >= $this->len) {
            return self::RESULT_DONE;
        }
        $ch = $this->s[$this->pos];
        if ($ch === '>') {
            return $this->stateData();
        } elseif (self::isLetter($ch)) {
            return $this->stateTagName();
        }
        $this->isClose = false;
        return $this->stateBogusComment();
    }

    private function stateTagNameClose(): int
    {
        $this->isClose = false;
        $this->setToken(self::TAG_NAME_CLOSE, $this->pos, 1);
        $this->pos += 1;
        $this->state = $this->pos < $this->len ? self::S_DATA : self::S_EOF;
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.10 */
    private function stateTagName(): int
    {
        $s = $this->s;
        $pos = $this->pos + strcspn($s, self::TAG_NAME_STOP, $this->pos);
        if ($pos < $this->len) {
            $ch = $s[$pos];
            if ($ch === '/') {
                $this->setToken(self::TAG_NAME_OPEN, $this->pos, $pos - $this->pos);
                $this->pos = $pos + 1;
                $this->state = self::S_SELF_CLOSING_START_TAG;
            } elseif ($ch === '>') {
                $this->tokenStart = $this->pos;
                $this->tokenLen = $pos - $this->pos;
                if ($this->isClose) {
                    $this->pos = $pos + 1;
                    $this->isClose = false;
                    $this->tokenType = self::TAG_CLOSE;
                    $this->state = self::S_DATA;
                } else {
                    $this->pos = $pos;
                    $this->tokenType = self::TAG_NAME_OPEN;
                    $this->state = self::S_TAG_NAME_CLOSE;
                }
            } else {
                // whitespace
                $this->setToken(self::TAG_NAME_OPEN, $this->pos, $pos - $this->pos);
                $this->pos = $pos + 1;
                $this->state = self::S_BEFORE_ATTRIBUTE_NAME;
            }
            return self::RESULT_TOKEN;
        }

        $this->setToken(self::TAG_NAME_OPEN, $this->pos, $this->len - $this->pos);
        $this->state = self::S_EOF;
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.34 */
    private function stateBeforeAttributeName(): int
    {
        // a loop instead of the mutual recursion with self_closing_start_tag
        while (true) {
            $ch = $this->skipWhite();
            if ($ch === self::CHAR_EOF) {
                return self::RESULT_DONE;
            }
            if ($ch === 0x2F) { // '/'
                $this->pos += 1;
                if ($this->pos < $this->len && $this->s[$this->pos] !== '>') {
                    continue;
                }
                return $this->stateSelfClosingStartTag();
            }
            if ($ch === 0x3E) { // '>'
                $this->state = self::S_DATA;
                $this->setToken(self::TAG_NAME_CLOSE, $this->pos, 1);
                $this->pos += 1;
                return self::RESULT_TOKEN;
            }
            return $this->stateAttributeName();
        }
    }

    private function stateAttributeName(): int
    {
        $s = $this->s;
        $pos = $this->pos + 1;
        if ($pos < $this->len) {
            $pos += strcspn($s, self::ATTR_NAME_STOP, $pos);
        }
        if ($pos < $this->len) {
            $ch = $s[$pos];
            $this->setToken(self::ATTR_NAME, $this->pos, $pos - $this->pos);
            if ($ch === '/') {
                $this->state = self::S_SELF_CLOSING_START_TAG;
                $this->pos = $pos + 1;
            } elseif ($ch === '=') {
                $this->state = self::S_BEFORE_ATTRIBUTE_VALUE;
                $this->pos = $pos + 1;
            } elseif ($ch === '>') {
                $this->state = self::S_TAG_NAME_CLOSE;
                $this->pos = $pos;
            } else {
                // whitespace
                $this->state = self::S_AFTER_ATTRIBUTE_NAME;
                $this->pos = $pos + 1;
            }
            return self::RESULT_TOKEN;
        }
        // EOF
        $this->setToken(self::ATTR_NAME, $this->pos, $this->len - $this->pos);
        $this->state = self::S_EOF;
        $this->pos = $this->len;
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.36 */
    private function stateAfterAttributeName(): int
    {
        $c = $this->skipWhite();
        if ($c === self::CHAR_EOF) {
            return self::RESULT_DONE;
        } elseif ($c === 0x2F) { // '/'
            $this->pos += 1;
            return $this->stateSelfClosingStartTag();
        } elseif ($c === 0x3D) { // '='
            $this->pos += 1;
            return $this->stateBeforeAttributeValue();
        } elseif ($c === 0x3E) { // '>'
            return $this->stateTagNameClose();
        }
        return $this->stateAttributeName();
    }

    /** 12.2.4.37 */
    private function stateBeforeAttributeValue(): int
    {
        $c = $this->skipWhite();
        if ($c === self::CHAR_EOF) {
            $this->state = self::S_EOF;
            return self::RESULT_DONE;
        }
        if ($c === 0x22) {
            return $this->stateAttributeValueQuote('"');
        } elseif ($c === 0x27) {
            return $this->stateAttributeValueQuote("'");
        } elseif ($c === 0x60) {
            // non-standard IE
            return $this->stateAttributeValueQuote('`');
        }
        return $this->stateAttributeValueNoQuote();
    }

    private function stateAttributeValueQuote(string $qchar): int
    {
        // skip the opening quote, unless we started in this state: an
        // input of '><foo should give a 0-length attribute value
        if ($this->pos > 0) {
            $this->pos += 1;
        }
        $idx = strpos($this->s, $qchar, $this->pos);
        if ($idx === false) {
            $this->setToken(self::ATTR_VALUE, $this->pos, $this->len - $this->pos);
            $this->state = self::S_EOF;
        } else {
            $this->setToken(self::ATTR_VALUE, $this->pos, $idx - $this->pos);
            $this->state = self::S_AFTER_ATTRIBUTE_VALUE_QUOTED;
            $this->pos += $this->tokenLen + 1;
        }
        return self::RESULT_TOKEN;
    }

    private function stateAttributeValueNoQuote(): int
    {
        $s = $this->s;
        $pos = $this->pos + strcspn($s, self::ATTR_VALUE_STOP, $this->pos);
        if ($pos < $this->len) {
            $this->setToken(self::ATTR_VALUE, $this->pos, $pos - $this->pos);
            if ($s[$pos] === '>') {
                $this->pos = $pos;
                $this->state = self::S_TAG_NAME_CLOSE;
            } else {
                // whitespace
                $this->pos = $pos + 1;
                $this->state = self::S_BEFORE_ATTRIBUTE_NAME;
            }
            return self::RESULT_TOKEN;
        }
        // EOF
        $this->state = self::S_EOF;
        $this->setToken(self::ATTR_VALUE, $this->pos, $this->len - $this->pos);
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.41 */
    private function stateAfterAttributeValueQuoted(): int
    {
        if ($this->pos >= $this->len) {
            return self::RESULT_DONE;
        }
        $ch = $this->s[$this->pos];
        if (isset(self::IS_WHITE[$ch])) {
            $this->pos += 1;
            return $this->stateBeforeAttributeName();
        } elseif ($ch === '/') {
            $this->pos += 1;
            return $this->stateSelfClosingStartTag();
        } elseif ($ch === '>') {
            $this->setToken(self::TAG_NAME_CLOSE, $this->pos, 1);
            $this->pos += 1;
            $this->state = self::S_DATA;
            return self::RESULT_TOKEN;
        }
        return $this->stateBeforeAttributeName();
    }

    /** 12.2.4.43 */
    private function stateSelfClosingStartTag(): int
    {
        if ($this->pos >= $this->len) {
            return self::RESULT_DONE;
        }
        if ($this->s[$this->pos] === '>') {
            $this->setToken(self::TAG_NAME_SELFCLOSE, $this->pos - 1, 2);
            $this->state = self::S_DATA;
            $this->pos += 1;
            return self::RESULT_TOKEN;
        }
        return $this->stateBeforeAttributeName();
    }

    /** 12.2.4.44 */
    private function stateBogusComment(): int
    {
        $idx = strpos($this->s, '>', $this->pos);
        if ($idx === false) {
            $this->setToken(self::TAG_COMMENT, $this->pos, $this->len - $this->pos);
            $this->pos = $this->len;
            $this->state = self::S_EOF;
        } else {
            $this->setToken(self::TAG_COMMENT, $this->pos, $idx - $this->pos);
            $this->pos = $idx + 1;
            $this->state = self::S_DATA;
        }
        return self::RESULT_TOKEN;
    }

    /** 12.2.4.44 ALT: <% ... %> */
    private function stateBogusComment2(): int
    {
        // C scans '%' by '%' for one followed by '>': the same as finding "%>"
        $idx = strpos($this->s, '%>', $this->pos);
        if ($idx === false) {
            $this->setToken(self::TAG_COMMENT, $this->pos, $this->len - $this->pos);
            $this->pos = $this->len;
            $this->state = self::S_EOF;
            return self::RESULT_TOKEN;
        }
        $this->setToken(self::TAG_COMMENT, $this->pos, $idx - $this->pos);
        $this->pos = $idx + 2;
        $this->state = self::S_DATA;
        return self::RESULT_TOKEN;
    }

    /** 8.2.4.45 */
    private function stateMarkupDeclarationOpen(): int
    {
        $remaining = $this->len - $this->pos;
        if ($remaining >= 7) {
            $word = substr($this->s, $this->pos, 7);
            if (strtr($word, 'doctype', 'DOCTYPE') === 'DOCTYPE') {
                return $this->stateDoctype();
            }
            if ($word === '[CDATA[') {
                $this->pos += 7;
                return $this->stateCdata();
            }
        }
        if ($remaining >= 2 && $this->s[$this->pos] === '-' && $this->s[$this->pos + 1] === '-') {
            $this->pos += 2;
            return $this->stateComment();
        }
        return $this->stateBogusComment();
    }

    /**
     * 12.2.4.48 - 12.2.4.51: comments end at EOF, "-->" or "-!>"
     * (NULs between the first '-' and the next character are skipped).
     */
    private function stateComment(): int
    {
        $s = $this->s;
        $len = $this->len;
        $pos = $this->pos;
        while (true) {
            $idx = strpos($s, '-', $pos);

            // nothing found, or fewer than 3 characters left
            if ($idx === false || $idx > $len - 3) {
                return $this->commentToEof();
            }

            // skip all NULs
            $offset = 1 + strspn($s, "\0", $idx + 1);
            if ($idx + $offset === $len) {
                return $this->commentToEof();
            }

            $ch = $s[$idx + $offset];
            if ($ch !== '-' && $ch !== '!') {
                $pos = $idx + 1;
                continue;
            }

            $offset += 1;
            if ($idx + $offset === $len) {
                return $this->commentToEof();
            }

            if ($s[$idx + $offset] !== '>') {
                $pos = $idx + 1;
                continue;
            }
            $offset += 1;

            // ends in --> or -!>
            $this->setToken(self::TAG_COMMENT, $this->pos, $idx - $this->pos);
            $this->pos = $idx + $offset;
            $this->state = self::S_DATA;
            return self::RESULT_TOKEN;
        }
    }

    private function commentToEof(): int
    {
        $this->state = self::S_EOF;
        $this->setToken(self::TAG_COMMENT, $this->pos, $this->len - $this->pos);
        return self::RESULT_TOKEN;
    }

    private function stateCdata(): int
    {
        // C scans ']' by ']' for one followed by "]>": the same as finding "]]>"
        $idx = strpos($this->s, ']]>', $this->pos);
        if ($idx === false) {
            $this->state = self::S_EOF;
            $this->setToken(self::DATA_TEXT, $this->pos, $this->len - $this->pos);
            return self::RESULT_TOKEN;
        }
        $this->state = self::S_DATA;
        $this->setToken(self::DATA_TEXT, $this->pos, $idx - $this->pos);
        $this->pos = $idx + 3;
        return self::RESULT_TOKEN;
    }

    /** 8.2.4.52 */
    private function stateDoctype(): int
    {
        $this->tokenStart = $this->pos;
        $this->tokenType = self::DOCTYPE;
        $idx = strpos($this->s, '>', $this->pos);
        if ($idx === false) {
            $this->state = self::S_EOF;
            $this->tokenLen = $this->len - $this->pos;
        } else {
            $this->state = self::S_DATA;
            $this->tokenLen = $idx - $this->pos;
            $this->pos = $idx + 1;
        }
        return self::RESULT_TOKEN;
    }
}

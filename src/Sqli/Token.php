<?php

/**
 * Part of libinjection-php, a PHP translation of libinjection
 * (https://github.com/libinjection/libinjection).
 *
 * Copyright (c) 2012-2016, Nick Galbreath
 * Copyright (c) 2017-2024, libinjection Contributors
 * Copyright (c) 2026, Vested Solutions Group (PHP translation)
 * BSD 3-Clause licence: see LICENSE.
 */

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Sqli;

/**
 * One SQL token (C: struct libinjection_sqli_token).
 *
 * Single characters are one-byte strings; "\0" stands for C's '\0' (unset).
 * $val holds at most 31 bytes, like the C token's char[32] buffer, and
 * $len is its length.
 *
 * @internal
 */
final class Token
{
    /** Offset of the token in the input. */
    public int $pos = 0;

    /** Length of $val (the token text, truncated to 31 bytes). */
    public int $len = 0;

    /** For variables: number of leading '@' (1 or 2). */
    public int $count = 0;

    /** Token type, one of the SqliState::TYPE_* characters. */
    public string $type = "\0";

    /** Opening quote character of a string, or "\0". */
    public string $strOpen = "\0";

    /** Closing quote character of a string, or "\0". */
    public string $strClose = "\0";

    /** Token text, at most 31 bytes. */
    public string $val = '';

    public function clear(): void
    {
        $this->pos = 0;
        $this->len = 0;
        $this->count = 0;
        $this->type = "\0";
        $this->strOpen = "\0";
        $this->strClose = "\0";
        $this->val = '';
    }

    public function copyFrom(self $src): void
    {
        $this->pos = $src->pos;
        $this->len = $src->len;
        $this->count = $src->count;
        $this->type = $src->type;
        $this->strOpen = $src->strOpen;
        $this->strClose = $src->strClose;
        $this->val = $src->val;
    }
}

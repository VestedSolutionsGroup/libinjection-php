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

namespace VestedSolutionsGroup\LibInjection;

use VestedSolutionsGroup\LibInjection\Sqli\SqliData;
use VestedSolutionsGroup\LibInjection\Sqli\SqliState;
use VestedSolutionsGroup\LibInjection\Xss\XssDetector;

/**
 * SQL injection and XSS detection, translated from the libinjection C
 * library. Inputs are treated as raw bytes.
 */
final class LibInjection
{
    /** Version of the C library this translation follows. */
    public const UPSTREAM_VERSION = '4.0.3';

    /** Upstream git commit this translation and its data were taken from. */
    public const UPSTREAM_COMMIT = SqliData::UPSTREAM_COMMIT;

    /**
     * Checks a value for SQL injection (C: libinjection_sqli).
     *
     * @param string      $input       the value to check (bytes; may contain NULs)
     * @param string|null $fingerprint set to the matching fingerprint (up to five
     *                                 token-type characters, e.g. "s&1c") when
     *                                 SQL injection is found, otherwise to ''
     */
    public static function sqli(string $input, ?string &$fingerprint = null): Result
    {
        $state = new SqliState($input);
        $result = $state->isSqli();
        $fingerprint = $result === Result::Injection ? $state->fingerprint : '';
        return $result;
    }

    /**
     * Checks a value for cross-site scripting (C: libinjection_xss).
     *
     * @param string $input the value to check (bytes; may contain NULs)
     */
    public static function xss(string $input): Result
    {
        return XssDetector::detect($input);
    }

    /**
     * Version of the C library this translation follows (C: libinjection_version).
     */
    public static function version(): string
    {
        return self::UPSTREAM_VERSION;
    }
}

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

/**
 * Outcome of a check (C: injection_result_t). The integer values match C's
 * LIBINJECTION_RESULT_TRUE (1), LIBINJECTION_RESULT_FALSE (0) and
 * LIBINJECTION_RESULT_ERROR (-1).
 */
enum Result: int
{
    /** Injection detected. */
    case Injection = 1;

    /** No injection detected. */
    case Benign = 0;

    /**
     * The parser reached an invalid state. libinjection 4 returns this
     * instead of aborting; its migration guide recommends treating it as
     * a detection (fail safe).
     */
    case Error = -1;

    /**
     * True unless the input was judged benign, so that errors are treated
     * as detections (fail safe).
     */
    public function isSuspicious(): bool
    {
        return $this !== self::Benign;
    }
}

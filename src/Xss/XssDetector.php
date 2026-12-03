<?php

/**
 * Part of libinjection-php, a PHP translation of libinjection
 * (https://github.com/libinjection/libinjection).
 *
 * Translated from src/libinjection_xss.c.
 *
 * Copyright (c) 2012-2016, Nick Galbreath
 * Copyright (c) 2017-2024, libinjection Contributors
 * Copyright (c) 2026, Vested Solutions Group (PHP translation)
 * BSD 3-Clause licence: see LICENSE.
 */

declare(strict_types=1);

namespace VestedSolutionsGroup\LibInjection\Xss;

use VestedSolutionsGroup\LibInjection\Result;

/**
 * XSS detection on top of the HTML5 tokenizer
 * (C: libinjection_xss and libinjection_is_xss).
 *
 * @internal Use LibInjection::xss() unless you need the internals.
 */
final class XssDetector
{
    private const ATTR_NONE = 0;
    private const ATTR_BLACK = 1;    // ban always
    private const ATTR_URL = 2;      // attribute value takes a URL-like object
    private const ATTR_STYLE = 3;
    private const ATTR_INDIRECT = 4; // attribute *name* is given in *value*

    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    /** Tag names that are always banned. */
    private const BLACK_TAGS = [
        'APPLET' => true, 'BASE' => true, 'COMMENT' => true, 'EMBED' => true, 'FRAME' => true,
        'FRAMESET' => true, 'HANDLER' => true, 'IFRAME' => true, 'IMPORT' => true, 'ISINDEX' => true,
        'LINK' => true, 'LISTENER' => true, 'META' => true, 'NOSCRIPT' => true, 'OBJECT' => true,
        'SCRIPT' => true, 'STYLE' => true, 'VMLFRAME' => true, 'XML' => true, 'XSS' => true,
    ];

    /** Attribute names and how their values are treated. */
    private const BLACK_ATTRS = [
        'ACTION' => self::ATTR_URL,
        'ATTRIBUTENAME' => self::ATTR_INDIRECT,
        'BY' => self::ATTR_URL,
        'BACKGROUND' => self::ATTR_URL,
        'DATAFORMATAS' => self::ATTR_BLACK,
        'DATASRC' => self::ATTR_BLACK,
        'DYNSRC' => self::ATTR_URL,
        'FILTER' => self::ATTR_STYLE,
        'FORMACTION' => self::ATTR_URL,
        'FOLDER' => self::ATTR_URL,
        'FROM' => self::ATTR_URL,
        'HANDLER' => self::ATTR_URL,
        'HREF' => self::ATTR_URL,
        'LOWSRC' => self::ATTR_URL,
        'POSTER' => self::ATTR_URL,
        'SRC' => self::ATTR_URL,
        'STYLE' => self::ATTR_STYLE,
        'TO' => self::ATTR_URL,
        'VALUES' => self::ATTR_URL,
        'XLINK:HREF' => self::ATTR_URL,
    ];

    /**
     * Event names: an attribute "on" + a name starting with one of these is
     * banned (C: BLACKATTREVENT, all TYPE_BLACK). Collected upstream from
     * WebKit, Chromium/Blink, Firefox/Gecko and the W3C/WHATWG specifications.
     */
    private const EVENTS = [
        'ABORT', 'ACCESSKEYNOTFOUND', 'ACTIVATE', 'ACTIVE', 'ADDSOURCEBUFFER', 'ADDSTREAM',
        'ADDTRACK', 'AFTERPAINT', 'AFTERPRINT', 'AFTERSCRIPTEXECUTE', 'ANIMATIONCANCEL',
        'ANIMATIONEND', 'ANIMATIONITERATION', 'ANIMATIONSTART', 'AUDIOEND', 'AUDIOCOMPLETE',
        'AUDIOPROCESS', 'AUDIOSTART', 'AUTOCOMPLETE', 'AUTOCOMPLETEERROR', 'AUXCLICK',
        'BACKGROUNDFETCHABORT', 'BACKGROUNDFETCHCLICK', 'BACKGROUNDFETCHFAIL',
        'BACKGROUNDFETCHSUCCESS', 'BEFOREACTIVATE', 'BEFORECOPY', 'BEFORECUT', 'BEFOREINPUT',
        'BEFORELOAD', 'BEFOREMATCH', 'BEFOREPASTE', 'BEFOREPRINT', 'BEFORESCRIPTEXECUTE',
        'BEFORETOGGLE', 'BEFOREUNLOAD', 'BEGINEVENT', 'BLOCKED', 'BLUR', 'BOUNDARY',
        'BUFFEREDAMOUNTLOW', 'BUFFEREDCHANGE', 'CACHED', 'CANCEL', 'CANPLAY', 'CANPLAYTHROUGH',
        'CHANGE', 'CHARGINGCHANGE', 'CHARGINGTIMECHANGE', 'CHECKING', 'CLICK', 'CLOSE', 'CLOSING',
        'COMPLETE', 'COMPOSITIONEND', 'COMPOSITIONSTART', 'COMPOSITIONCHANGE', 'COMPOSITIONUPDATE',
        'COMMAND', 'CONFIGURATIONCHANGE', 'CONNECT', 'CONNECTING', 'CONNECTIONSTATECHANGE',
        'CONTENTVISIBILITYAUTOSTATECHANGE', 'CONTEXTLOST', 'CONTEXTMENU', 'CONTEXTRESTORED',
        'CONTROLLERCHANGE', 'COOKIECHANGE', 'COORDINATORSTATECHANGE', 'COPY', 'COUPONCODECHANGED',
        'CUECHANGE', 'CURRENTENTRYCHANGE', 'CUT', 'DATAAVAILABLE', 'DATACHANNEL', 'DBLCLICK',
        'DEQUEUE', 'DEVICECHANGE', 'DEVICELIGHT', 'DEVICEMOTION', 'DEVICEORIENTATION',
        'DEVICEORIENTATIONABSOLUTE', 'DISCHARGINGTIMECHANGE', 'DISCONNECT', 'DISPOSE',
        'DOMACTIVATE', 'DOMCHARACTERDATAMODIFIED', 'DOMCONTENTLOADED', 'DOMNODEINSERTED',
        'DOMNODEINSERTEDINTODOCUMENT', 'DOMNODEREMOVED', 'DOMNODEREMOVEDFROMDOCUMENT',
        'DOMSUBTREEMODIFIED', 'DOWNLOADING', 'DRAG', 'DRAGEND', 'DRAGENTER', 'DRAGLEAVE',
        'DRAGEXIT', 'DRAGOVER', 'DRAGSTART', 'DROP', 'DURATIONCHANGE', 'EMPTIED', 'ENCRYPTED',
        'EDGEUICANCELED', 'EDGEUICOMPLETED', 'EDGEUISTARTED', 'EDITORBEFOREINPUT', 'EDITORINPUT',
        'END', 'ENDED', 'ENDEVENT', 'ENDSTREAMING', 'ENTER', 'ENTERPICTUREINPICTURE', 'ERROR',
        'EXIT', 'FENCEDTREECLICK', 'FETCH', 'FINISH', 'FOCUS', 'FOCUSIN', 'FOCUSOUT',
        'FORMCHANGE', 'FORMCHECKBOXSTATECHANGE', 'FORMDATA', 'FORMINVALID',
        'FORMRADIOSTATECHANGE', 'FORMRESET', 'FORMSELECT', 'FORMSUBMIT', 'FULLSCREENCHANGE',
        'FULLSCREENERROR', 'GAMEPADAXISMOVE', 'GAMEPADBUTTONDOWN', 'GAMEPADBUTTONUP',
        'GAMEPADCONNECTED', 'GAMEPADDISCONNECTED', 'GATHERINGSTATECHANGE', 'GESTURECHANGE',
        'GESTUREEND', 'GESTURESCROLLEND', 'GESTURESCROLLSTART', 'GESTURESCROLLUPDATE',
        'GESTURESTART', 'GESTURETAP', 'GESTURETAPDOWN', 'GOTPOINTERCAPTURE', 'HASHCHANGE',
        'ICECANDIDATE', 'ICECANDIDATEERROR', 'ICECONNECTIONSTATECHANGE', 'ICEGATHERINGSTATECHANGE',
        'IMAGEABORT', 'INACTIVE', 'INPUT', 'INPUTSOURCESCHANGE', 'INSTALL', 'INVALID', 'INVOKE',
        'KEYDOWN', 'KEYPRESS', 'KEYSTATUSESCHANGE', 'KEYUP', 'LANGUAGECHANGE',
        'LEAVEPICTUREINPICTURE', 'LEGACYATTRMODIFIED', 'LEGACYCHARACTERDATAMODIFIED',
        'LEGACYDOMACTIVATE', 'LEGACYDOMFOCUSIN', 'LEGACYDOMFOCUSOUT', 'LEGACYMOUSELINEORPAGESCROLL',
        'LEGACYMOUSEPIXELSCROLL', 'LEGACYNODEINSERTED', 'LEGACYNODEINSERTEDINTODOCUMENT',
        'LEGACYNODEREMOVED', 'LEGACYNODEREMOVEDFROMDOCUMENT', 'LEGACYSUBTREEMODIFIED',
        'LEGACYTEXTINPUT', 'LEVELCHANGE', 'LOAD', 'LOADEDDATA', 'LOADEDMETADATA', 'LOADEND',
        'LOADING', 'LOADINGDONE', 'LOADINGERROR', 'LOADSTART', 'LOSTPOINTERCAPTURE',
        'MAGNIFYGESTURE', 'MAGNIFYGESTURESTART', 'MAGNIFYGESTUREUPDATE', 'MARK',
        'MEDIARECORDERDATAAVAILABLE', 'MEDIARECORDERSTOP', 'MEDIARECORDERWARNING',
        'MERCHANTVALIDATION', 'MESSAGE', 'MESSAGEERROR', 'MOUSEDOUBLECLICK', 'MOUSEDOWN',
        'MOUSEENTER', 'MOUSEEXPLOREBYTOUCH', 'MOUSEHITTEST', 'MOUSELEAVE', 'MOUSELONGTAP',
        'MOUSEMOVE', 'MOUSEOUT', 'MOUSEOVER', 'MOUSEUP', 'MOUSEWHEEL', 'MOZFULLSCREENCHANGE',
        'MOZFULLSCREENERROR', 'MOZPOINTERLOCKCHANGE', 'MOZPOINTERLOCKERROR', 'MOZVISUALRESIZE',
        'MOZVISUALSCROLL', 'MUTE', 'NAVIGATE', 'NAVIGATEERROR', 'NAVIGATESUCCESS',
        'NEGOTIATIONNEEDED', 'NEXTTRACK', 'NOMATCH', 'NOTIFICATIONCLICK', 'NOTIFICATIONCLOSE',
        'NOUPDATE', 'OBSOLETE', 'OFFLINE', 'ONLINE', 'OPEN', 'ORIENTATIONCHANGE',
        'OVERFLOWCHANGED', 'OVERSCROLL', 'PAGEHIDE', 'PAGEREVEAL', 'PAGESHOW', 'PAGESWAP', 'PASTE',
        'PAUSE', 'PAYERDETAILCHANGE', 'PAYMENTAUTHORIZED', 'PAYMENTMETHODCHANGE',
        'PAYMENTMETHODSELECTED', 'PLAY', 'PLAYING', 'POINTERAUXCLICK', 'POINTERCANCEL',
        'POINTERCLICK', 'POINTERDOWN', 'POINTERENTER', 'POINTERGOTCAPTURE', 'POINTERLEAVE',
        'POINTERLOCKCHANGE', 'POINTERLOCKERROR', 'POINTERLOSTCAPTURE', 'POINTERMOVE', 'POINTEROUT',
        'POINTEROVER', 'POINTERRAWUPDATE', 'POINTERUP', 'POPSTATE', 'PRESSTAPGESTURE',
        'PREVIOUSTRACK', 'PROPERTYCHANGE', 'PROCESSORERROR', 'PROGRESS', 'PUSH', 'PUSHNOTIFICATION',
        'PUSHSUBSCRIPTIONCHANGE', 'QUALITYCHANGE', 'RATECHANGE', 'READYSTATECHANGE', 'REDRAW',
        'REJECTIONHANDLED', 'RELEASE', 'REMOVE', 'REMOVESOURCEBUFFER', 'REMOVESTREAM',
        'REMOVETRACK', 'REPEAT', 'REPEATEVENT', 'RESET', 'RESIZE', 'RESOURCETIMINGBUFFERFULL',
        'RESULT', 'RESUME', 'ROTATEGESTURE', 'ROTATEGESTURESTART', 'ROTATEGESTUREUPDATE',
        'RTCTRANSFORM', 'SCROLL', 'SCROLLEDAREACHANGED', 'SCROLLEND', 'SCROLLPORTOVERFLOW',
        'SCROLLPORTUNDERFLOW', 'SCROLLSNAPCHANGE', 'SCROLLSNAPCHANGING', 'SEARCH',
        'SECURITYPOLICYVIOLATION', 'SEEKED', 'SEEKING', 'SELECT', 'SELECTEDCANDIDATEPAIRCHANGE',
        'SELECTEND', 'SELECTIONCHANGE', 'SELECTSTART', 'SHIPPINGADDRESSCHANGE',
        'SHIPPINGCONTACTSELECTED', 'SHIPPINGMETHODSELECTED', 'SHIPPINGOPTIONCHANGE', 'SHOW',
        'SIGNALINGSTATECHANGE', 'SLOTCHANGE', 'SMILBEGINEVENT', 'SMILENDEVENT', 'SMILREPEATEVENT',
        'SORT', 'SOUNDEND', 'SOUNDSTART', 'SOURCECLOSE', 'SOURCEENDED', 'SOURCEOPEN', 'SPEECHEND',
        'SPEECHSTART', 'SQUEEZE', 'SQUEEZEEND', 'SQUEEZESTART', 'STALLED', 'START', 'STARTED',
        'STARTSTREAMING', 'STATECHANGE', 'STOP', 'STORAGE', 'SUBMIT', 'SVGLOAD', 'SVGSCROLL',
        'SWIPEGESTURE', 'SWIPEGESTUREEND', 'SWIPEGESTUREMAYSTART', 'SWIPEGESTURESTART',
        'SWIPEGESTUREUPDATE', 'SUCCESS', 'SUSPEND', 'TAPGESTURE', 'TEXTINPUT', 'TIMEOUT',
        'TIMEUPDATE', 'TOGGLE', 'TONECHANGE', 'TOUCHCANCEL', 'TOUCHEND', 'TOUCHFORCECHANGE',
        'TOUCHMOVE', 'TOUCHSTART', 'TRACK', 'TRANSITIONCANCEL', 'TRANSITIONEND', 'TRANSITIONRUN',
        'TRANSITIONSTART', 'UNCAPTUREDERROR', 'UNHANDLEDREJECTION', 'UNIDENTIFIEDEVENT', 'UNLOAD',
        'UNMUTE', 'USERPROXIMITY', 'UPDATE', 'UPDATEEND', 'UPDATEFOUND', 'UPDATEREADY',
        'UPDATESTART', 'UPGRADENEEDED', 'VALIDATEMERCHANT', 'VERSIONCHANGE', 'VISIBILITYCHANGE',
        'VOICESCHANGED', 'VOLUMECHANGE', 'VRDISPLAYACTIVATE', 'VRDISPLAYCONNECT',
        'VRDISPLAYDEACTIVATE', 'VRDISPLAYDISCONNECT', 'VRDISPLAYPRESENTCHANGE', 'WAITING',
        'WAITINGFORKEY', 'WEBGLCONTEXTCREATIONERROR', 'WEBGLCONTEXTLOST', 'WEBGLCONTEXTRESTORED',
        'WEBKITANIMATIONEND', 'WEBKITANIMATIONITERATION', 'WEBKITANIMATIONSTART',
        'WEBKITASSOCIATEFORMCONTROLS', 'WEBKITAUTOFILLREQUEST', 'WEBKITBEFORETEXTINSERTED',
        'WEBKITBEGINFULLSCREEN', 'WEBKITCURRENTPLAYBACKTARGETISWIRELESSCHANGED',
        'WEBKITENDFULLSCREEN', 'WEBKITFULLSCREENCHANGE', 'WEBKITFULLSCREENERROR', 'WEBKITKEYADDED',
        'WEBKITKEYERROR', 'WEBKITKEYMESSAGE', 'WEBKITMEDIASESSIONMETADATACHANGED',
        'WEBKITMOUSEFORCECHANGED', 'WEBKITMOUSEFORCEDOWN', 'WEBKITMOUSEFORCEUP',
        'WEBKITMOUSEFORCEWILLBEGIN', 'WEBKITNEEDKEY', 'WEBKITNETWORKINFOCHANGE',
        'WEBKITPLAYBACKTARGETAVAILABILITYCHANGED', 'WEBKITPRESENTATIONMODECHANGED',
        'WEBKITREMOVESOURCEBUFFER', 'WEBKITSHADOWROOTATTACHED', 'WEBKITSOURCECLOSE',
        'WEBKITSOURCEENDED', 'WEBKITSOURCEOPEN', 'WEBKITTRANSITIONEND', 'WHEEL', 'WRITE',
        'WRITEEND', 'WRITESTART', 'XULBROADCAST', 'XULCOMMANDUPDATE', 'XULPOPUPHIDDEN',
        'XULPOPUPHIDING', 'XULPOPUPSHOWING', 'XULPOPUPSHOWN', 'XULSYSTEMSTATUSBARCLICK', 'ZOOM',
    ];

    /** URL schemes checked by is_black_url(), in C's order. */
    private const BLACK_URL_PREFIXES = ['DATA', 'VIEW-SOURCE', 'JAVA', 'VBSCRIPT'];

    /** Bytes skipped at the start of a URL: <= 32 or >= 127 as a signed char. */
    private const URL_LEADING_SKIP = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F"
        . "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x20"
        . "\x7F\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8A\x8B\x8C\x8D\x8E\x8F"
        . "\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9A\x9B\x9C\x9D\x9E\x9F"
        . "\xA0\xA1\xA2\xA3\xA4\xA5\xA6\xA7\xA8\xA9\xAA\xAB\xAC\xAD\xAE\xAF"
        . "\xB0\xB1\xB2\xB3\xB4\xB5\xB6\xB7\xB8\xB9\xBA\xBB\xBC\xBD\xBE\xBF"
        . "\xC0\xC1\xC2\xC3\xC4\xC5\xC6\xC7\xC8\xC9\xCA\xCB\xCC\xCD\xCE\xCF"
        . "\xD0\xD1\xD2\xD3\xD4\xD5\xD6\xD7\xD8\xD9\xDA\xDB\xDC\xDD\xDE\xDF"
        . "\xE0\xE1\xE2\xE3\xE4\xE5\xE6\xE7\xE8\xE9\xEA\xEB\xEC\xED\xEE\xEF"
        . "\xF0\xF1\xF2\xF3\xF4\xF5\xF6\xF7\xF8\xF9\xFA\xFB\xFC\xFD\xFE\xFF";

    /** Bytes 0-32: leading whitespace and control characters. */
    private const CONTROL_AND_SPACE = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F"
        . "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x20";

    /** Characters browsers strip anywhere in a URL (plus NUL). */
    private const URL_STRIPPED = "\0\t\n\r";

    /** Named entities html_decode_char_at() decodes (case-sensitive, ';' required). */
    private const STRIPPED_ENTITIES = ['&Tab;' => 9, '&NewLine;' => 10];

    /** @var array<string, true>|null event names as a set */
    private static ?array $eventSet = null;

    /** @var list<int>|null distinct event name lengths, ascending */
    private static ?array $eventLengths = null;

    /**
     * Tests the input in each HTML context (C: libinjection_xss).
     */
    public static function detect(string $s): Result
    {
        foreach (
            [
                Html5State::DATA_STATE, Html5State::VALUE_NO_QUOTE, Html5State::VALUE_SINGLE_QUOTE,
                Html5State::VALUE_DOUBLE_QUOTE, Html5State::VALUE_BACK_QUOTE,
            ] as $flags
        ) {
            $result = self::isXss($s, $flags);
            if ($result !== Result::Benign) {
                return $result;
            }
        }
        return Result::Benign;
    }

    /**
     * Tests the input in one HTML context (C: libinjection_is_xss).
     *
     * @param int $flags one of the Html5State::DATA_STATE / VALUE_* constants
     */
    public static function isXss(string $s, int $flags): Result
    {
        $h5 = new Html5State($s, $flags);
        $attr = self::ATTR_NONE;

        while (($parserResult = $h5->next()) === Html5State::RESULT_TOKEN) {
            $type = $h5->tokenType;
            if ($type !== Html5State::ATTR_VALUE) {
                $attr = self::ATTR_NONE;
            }

            if ($type === Html5State::DOCTYPE) {
                return Result::Injection;
            } elseif ($type === Html5State::TAG_NAME_OPEN) {
                if (self::isBlackTag($h5->token())) {
                    return Result::Injection;
                }
            } elseif ($type === Html5State::ATTR_NAME) {
                $attr = self::isBlackAttr($h5->token());
            } elseif ($type === Html5State::ATTR_VALUE) {
                switch ($attr) {
                    case self::ATTR_BLACK:
                    case self::ATTR_STYLE:
                        return Result::Injection;
                    case self::ATTR_URL:
                        if (self::isBlackUrl($s, $h5->tokenStart, $h5->tokenLen)) {
                            return Result::Injection;
                        }
                        break;
                    case self::ATTR_INDIRECT:
                        // an attribute name given in a value
                        if (self::isBlackAttr($h5->token()) !== self::ATTR_NONE) {
                            return Result::Injection;
                        }
                        break;
                }
                $attr = self::ATTR_NONE;
            } elseif ($type === Html5State::TAG_COMMENT) {
                $token = $h5->token();

                // IE uses "`" as a tag-ending character
                if (str_contains($token, '`')) {
                    return Result::Injection;
                }

                $len = $h5->tokenLen;
                if ($len > 3) {
                    // IE conditional comment
                    if ($token[0] === '[' && ($token[1] === 'i' || $token[1] === 'I')
                        && ($token[2] === 'f' || $token[2] === 'F')) {
                        return Result::Injection;
                    }
                    if (self::upper(substr($token, 0, 3)) === 'XML') {
                        return Result::Injection;
                    }
                }

                if ($len > 5) {
                    // IE <?import pseudo-tag, XML entity definition
                    $head = self::upper(substr($token, 0, 6));
                    if ($head === 'IMPORT' || $head === 'ENTITY') {
                        return Result::Injection;
                    }
                }
            }
        }

        return $parserResult === Html5State::RESULT_ERROR ? Result::Error : Result::Benign;
    }

    private static function upper(string $s): string
    {
        return strtr($s, self::LOWER, self::UPPER);
    }

    /**
     * C: is_black_tag(). Embedded NULs in the tag name are ignored.
     */
    private static function isBlackTag(string $s): bool
    {
        if (strlen($s) < 3) {
            return false;
        }
        if (isset(self::BLACK_TAGS[self::upper(str_replace("\0", '', $s))])) {
            return true;
        }
        // anything SVG or XSL(T) related
        $head = self::upper(substr($s, 0, 3));
        return $head === 'SVG' || $head === 'XSL';
    }

    /**
     * C: is_black_attr().
     */
    private static function isBlackAttr(string $s): int
    {
        $len = strlen($s);
        if ($len < 2) {
            return self::ATTR_NONE;
        }

        if ($len >= 5) {
            // JavaScript on* event handlers: "on" followed by an event name
            // (as a prefix: C compares only the event name's length)
            if (($s[0] === 'o' || $s[0] === 'O') && ($s[1] === 'n' || $s[1] === 'N')) {
                $rest = self::upper(substr($s, 2));
                $restLen = $len - 2;
                self::$eventSet ??= self::buildEventSet();
                foreach (self::$eventLengths as $n) {
                    if ($n > $restLen) {
                        break;
                    }
                    if (isset(self::$eventSet[substr($rest, 0, $n)])) {
                        return self::ATTR_BLACK;
                    }
                }
            }

            // XMLNS and XLINK can be used to create arbitrary tags
            $head = self::upper(substr($s, 0, 5));
            if ($head === 'XMLNS' || $head === 'XLINK') {
                return self::ATTR_BLACK;
            }
        }

        return self::BLACK_ATTRS[self::upper(str_replace("\0", '', $s))] ?? self::ATTR_NONE;
    }

    /**
     * @return array<string, true>
     */
    private static function buildEventSet(): array
    {
        $set = [];
        $lengths = [];
        foreach (self::EVENTS as $name) {
            $set[$name] = true;
            $lengths[strlen($name)] = true;
        }
        $lengths = array_keys($lengths);
        sort($lengths);
        self::$eventLengths = $lengths;
        return $set;
    }

    /**
     * C: is_black_url(), on $s[$start, $start + $len).
     */
    private static function isBlackUrl(string $s, int $start, int $len): bool
    {
        // skip whitespace, control and high-bit bytes
        $skip = $len > 0 ? strspn($s, self::URL_LEADING_SKIP, $start, $len) : 0;
        $start += $skip;
        $len -= $skip;

        foreach (self::BLACK_URL_PREFIXES as $prefix) {
            if (self::htmlEncodeStartsWith($prefix, $s, $start, $len)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Does the HTML-encoded $s[$i, $i + $n) start with the upper-case
     * $prefix, case-insensitively? Leading whitespace and control
     * characters are ignored, as are NUL, TAB, LF and CR anywhere
     * (C: htmlencode_startswith).
     */
    private static function htmlEncodeStartsWith(string $prefix, string $s, int $i, int $n): bool
    {
        $ai = 0;
        $alen = strlen($prefix);
        $first = true;
        $consumed = 0;

        while ($n > 0) {
            if ($ai === $alen) {
                return true;
            }

            // fast paths for runs of raw bytes the loop below would skip
            $c = $s[$i];
            if ($first && ord($c) <= 0x20) {
                $k = strspn($s, self::CONTROL_AND_SPACE, $i, $n);
                $i += $k;
                $n -= $k;
                continue;
            }
            if (!$first && ($c === "\0" || $c === "\t" || $c === "\n" || $c === "\r")) {
                $k = strspn($s, self::URL_STRIPPED, $i, $n);
                $i += $k;
                $n -= $k;
                continue;
            }

            $cb = self::htmlDecodeCharAt($s, $i, $n, $consumed);
            $i += $consumed;
            $n -= $consumed;

            if ($first && $cb <= 32) {
                // ignore leading whitespace and control characters
                continue;
            }
            $first = false;

            if ($cb === 0 || $cb === 9 || $cb === 10 || $cb === 13) {
                // browsers strip TAB, LF and CR anywhere in a URL
                continue;
            }

            if ($cb > 255) {
                // no ASCII letter (C must not truncate it into one)
                return false;
            }

            if ($cb >= 0x61 && $cb <= 0x7A) {
                $cb -= 0x20;
            }

            if ($prefix[$ai] !== chr($cb)) {
                return false;
            }
            $ai++;
        }

        return $ai === $alen;
    }

    /**
     * Decodes one character, or a numeric HTML entity (&#65; &#x41;, ';'
     * optional) or &Tab; / &NewLine;, at $s[$i] with $len bytes available
     * (C: html_decode_char_at). Sets $consumed to the bytes used.
     */
    private static function htmlDecodeCharAt(string $s, int $i, int $len, int &$consumed): int
    {
        if ($len <= 0) {
            $consumed = 0;
            return -1;
        }

        $consumed = 1;
        $c0 = $s[$i];
        if ($c0 !== '&' || $len < 3) {
            return ord($c0);
        }
        $c2 = $s[$i + 2];
        $hex = $c2 === 'x' || $c2 === 'X';
        if ($hex && $len < 4) {
            return ord($c0);
        }

        if ($s[$i + 1] !== '#') {
            // named entities are not decoded, except &Tab; and &NewLine;
            foreach (self::STRIPPED_ENTITIES as $name => $value) {
                $nlen = strlen($name);
                if ($len >= $nlen && substr_compare($s, $name, $i, $nlen) === 0) {
                    $consumed = $nlen;
                    return $value;
                }
            }
            return 0x26; // '&'
        }

        if ($hex) {
            $val = self::hexValue($s[$i + 3]);
            if ($val < 0) {
                // degenerate case '&#[?]'
                return 0x26;
            }
            $k = 4;
            while ($k < $len) {
                $c = $s[$i + $k];
                if ($c === ';') {
                    $consumed = $k + 1;
                    return $val;
                }
                $d = self::hexValue($c);
                if ($d < 0) {
                    $consumed = $k;
                    return $val;
                }
                $val = $val * 16 + $d;
                if ($val > 0x1000FF) {
                    return 0x26;
                }
                ++$k;
            }
            $consumed = $k;
            return $val;
        }

        $val = ord($c2) - 0x30;
        if ($val < 0 || $val > 9) {
            return 0x26;
        }
        $k = 3;
        while ($k < $len) {
            $c = $s[$i + $k];
            if ($c === ';') {
                $consumed = $k + 1;
                return $val;
            }
            $d = ord($c) - 0x30;
            if ($d < 0 || $d > 9) {
                $consumed = $k;
                return $val;
            }
            $val = $val * 10 + $d;
            if ($val > 0x1000FF) {
                return 0x26;
            }
            ++$k;
        }
        $consumed = $k;
        return $val;
    }

    private static function hexValue(string $c): int
    {
        $o = ord($c);
        if ($o >= 0x30 && $o <= 0x39) {
            return $o - 0x30;
        }
        if ($o >= 0x61 && $o <= 0x66) {
            return $o - 0x57;
        }
        if ($o >= 0x41 && $o <= 0x46) {
            return $o - 0x37;
        }
        return -1;
    }
}

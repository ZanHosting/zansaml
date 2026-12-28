<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml;

use DOMDocument;
use DOMElement;
use DOMText;
use ZanHosting\ZanSaml\_enum\SamlFailure;
use ZanHosting\ZanSaml\_enum\SamlNamespace;
use function base64_decode;
use function checkdate;
use function gmmktime;
use function htmlspecialchars;
use function libxml_clear_errors;
use function libxml_use_internal_errors;
use function mb_check_encoding;
use function preg_match;
use function preg_replace;
use function str_contains;
use function str_starts_with;
use function stripos;
use function strlen;
use function strpos;
use function substr;
use function trim;
use const ENT_QUOTES;
use const ENT_XML1;
use const LIBXML_NOERROR;
use const LIBXML_NONET;
use const LIBXML_NOWARNING;

/**
 * Strict, single-pass XML parser for SAML documents. Requires UTF-8 without a
 * DOCTYPE declaration (preventing entity expansion and external file access)
 * and parses with network access disabled. Both verification and extraction
 * operate on the same DOM tree without re-parsing.
 *
 * @internal
 */
final class SamlXml
{
    /** Characters treated as whitespace in XML. */
    public const string WHITE_SPACE = " \t\r\n";

    /** SAML UTC timestamp format (second or fractional-second precision, ending in `Z`). */
    private const string TIME_PATTERN = '/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/D';

    private const string UTF8_BYTE_ORDER_MARK = "\xEF\xBB\xBF";

    private function __construct() {}

    /**
     * Parses `$xml` into a DOMDocument or returns a SamlFailure. When
     * `$elementsAndTextOnly` is true (as for SAML responses), comments,
     * processing instructions, and CDATA sections are rejected because they
     * can cause the parsed text to diverge from the signed text.
     */
    public static function read(
        string $xml,
        int $longestBytes,
        bool $elementsAndTextOnly,
    ): DOMDocument|SamlFailure {
        $length = strlen(string: $xml);
        if ($length === 0 || $length > $longestBytes) {
            return SamlFailure::TOO_LONG;
        }
        // Reject NUL bytes so UTF-16/UTF-32 payloads cannot sneak past UTF-8 validation.
        $isUtf8 =
            !str_contains(haystack: $xml, needle: "\0")
            && mb_check_encoding(value: $xml, encoding: 'UTF-8');
        if (!$isUtf8) {
            return SamlFailure::ENCODING;
        }
        $start = str_starts_with(
            haystack: $xml,
            needle: self::UTF8_BYTE_ORDER_MARK,
        )
            ? 3
            : 0;
        $bodyStart = $start;
        $opensWithDeclaration =
            substr(string: $xml, offset: $start, length: 5)
                === '<?xml'
            && str_contains(
                haystack: self::WHITE_SPACE,
                needle: substr(string: $xml, offset: $start + 5, length: 1),
            );
        if ($opensWithDeclaration) {
            $declarationEnd = strpos(
                haystack: $xml,
                needle: '?>',
                offset: $start,
            );
            if ($declarationEnd === false) {
                return SamlFailure::NOT_XML;
            }
            $declaration = substr(
                string: $xml,
                offset: $start,
                length: $declarationEnd - $start,
            );
            // Bytes are already verified as UTF-8; reject declarations claiming another encoding.
            $namesAnEncoding =
                stripos(
                    haystack: $declaration,
                    needle: 'encoding',
                ) !== false;
            $namesUtf8 =
                preg_match(
                    pattern: '/\sencoding\s*=\s*(["\'])utf-8\1/i',
                    subject: $declaration,
                ) === 1;
            if ($namesAnEncoding && !$namesUtf8) {
                return SamlFailure::ENCODING;
            }
            $bodyStart = $declarationEnd + 2;
        }
        if (stripos(haystack: $xml, needle: '<!DOCTYPE') !== false) {
            return SamlFailure::DOCTYPE;
        }
        $holdsMoreThanElementsAndText =
            str_contains(
                haystack: $xml,
                needle: '<!--',
            )
            || str_contains(haystack: $xml, needle: '<![CDATA[')
            || strpos(haystack: $xml, needle: '<?', offset: $bodyStart)
                !== false;
        if ($elementsAndTextOnly && $holdsMoreThanElementsAndText) {
            return SamlFailure::COMMENT;
        }
        $document = new DOMDocument();
        // Never pass flags that load DTDs, expand entities, or process XInclude.
        $parsed = $document->loadXML(
            source: $xml,
            options: LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING,
        );
        if (!$parsed || $document->documentElement === null) {
            return SamlFailure::NOT_XML;
        }
        if ($document->doctype !== null) {
            return SamlFailure::DOCTYPE;
        }
        return $document;
    }

    public static function is(
        DOMElement $element,
        SamlNamespace $namespace,
        string $name,
    ): bool {
        return (
            $element->localName === $name
                && $element->namespaceURI === $namespace->value
        );
    }

    /**
     * Returns an element's direct child elements in document order.
     *
     * @return list<DOMElement>
     */
    public static function childElements(DOMElement $parent): array
    {
        $children = [];
        for ($child = $parent->firstChild; $child !== null; $child = $child->nextSibling) {
            if ($child instanceof DOMElement) {
                $children[] = $child;
            }
        }
        return $children;
    }

    /**
     * Groups an element's direct child elements by `{namespace}localName`.
     *
     * @return array<string, list<DOMElement>>
     */
    public static function childElementsByName(DOMElement $parent): array
    {
        $byName = [];
        foreach (self::childElements(parent: $parent) as $child) {
            $byName['{' . $child->namespaceURI . '}' . $child->localName][] = $child;
        }
        return $byName;
    }

    /** Formats a Clark-notation key matching childElementsByName(). */
    public static function name(SamlNamespace $namespace, string $name): string
    {
        return '{' . $namespace->value . '}' . $name;
    }

    /** Returns true if an element contains only child elements and whitespace text nodes. */
    public static function holdsOnlyElements(DOMElement $parent): bool
    {
        for ($child = $parent->firstChild; $child !== null; $child = $child->nextSibling) {
            $isWhiteSpace =
                $child instanceof DOMText
                && trim(
                    string: $child->data,
                    characters: self::WHITE_SPACE,
                ) === '';
            if (!$child instanceof DOMElement && !$isWhiteSpace) {
                return false;
            }
        }
        return true;
    }

    /** Returns an element's text content with surrounding XML whitespace trimmed. */
    public static function text(DOMElement $element): string
    {
        return trim(
            string: $element->textContent,
            characters: self::WHITE_SPACE,
        );
    }

    /** Decodes strict base64 from an element's text (ignoring whitespace), or returns null if invalid or empty. */
    public static function base64(DOMElement $element): ?string
    {
        $compact = preg_replace(
            pattern: '/[ \t\r\n]+/',
            replacement: '',
            subject: $element->textContent,
        );
        $bytes =
            $compact === null || $compact === ''
                ? false
                : base64_decode(
                    string: $compact,
                    strict: true,
                );
        return $bytes === false || $bytes === '' ? null : $bytes;
    }

    /**
     * Serializes an element in exclusive canonical XML (comments stripped),
     * treating `$inclusivePrefixes` as inclusive. Returns null if libxml
     * fails (for example, on relative or malformed namespace URIs), suppressing
     * libxml warnings so crafted inputs fail cleanly.
     *
     * @param list<string> $inclusivePrefixes
     */
    public static function canonical(
        DOMElement $element,
        array $inclusivePrefixes = [],
    ): ?string {
        $previous = libxml_use_internal_errors(use_errors: true);
        $canonical = $element->C14N(
            exclusive: true,
            withComments: false,
            nsPrefixes: $inclusivePrefixes === [] ? null : $inclusivePrefixes,
        );
        libxml_clear_errors();
        libxml_use_internal_errors(use_errors: $previous);
        return $canonical === false ? null : $canonical;
    }

    /** Escapes text for use in XML element content or quoted attribute values. */
    public static function escaped(string $text): string
    {
        return htmlspecialchars(
            string: $text,
            flags: ENT_QUOTES | ENT_XML1,
            encoding: 'UTF-8',
        );
    }

    /** Parses a SAML UTC timestamp into Unix seconds, or returns null if invalid. */
    public static function time(string $written): ?int
    {
        if (
            preg_match(
                pattern: self::TIME_PATTERN,
                subject: $written,
                matches: $parts,
            ) !== 1
        ) {
            return null;
        }
        [$year, $month, $day, $hour, $minute, $second] = [
            (int)$parts[1],
            (int)$parts[2],
            (int)$parts[3],
            (int)$parts[4],
            (int)$parts[5],
            (int)$parts[6],
        ];
        $isATime =
            checkdate(month: $month, day: $day, year: $year)
            && $hour < 24
            && $minute < 60
            && $second < 60;
        if (!$isATime) {
            return null;
        }
        $unixSeconds = gmmktime(
            hour: $hour,
            minute: $minute,
            second: $second,
            month: $month,
            day: $day,
            year: $year,
        );
        return $unixSeconds === false ? null : $unixSeconds;
    }
}

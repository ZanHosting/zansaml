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
 * XML as SAML is read here: strictly, by one parser, once. A document is
 * UTF-8 with no document type declaration, so it defines no entities and
 * names no outside file, and it is parsed with network access off. What is
 * checked and what is read afterwards is the same tree, never a second
 * parse of the same text.
 */
final class SamlXml
{
    /** The characters XML counts as white space. */
    public const string WHITE_SPACE = " \t\r\n";

    /** A time as SAML writes one: UTC to the second or finer, ending in Z. */
    private const string TIME_PATTERN = '/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/D';

    private const string UTF8_BYTE_ORDER_MARK = "\xEF\xBB\xBF";

    private function __construct() {}

    /**
     * The document `$xml` is, or why it is refused. With
     * `$elementsAndTextOnly`, as a response is read, a comment, a
     * processing instruction or a CDATA section anywhere refuses it too:
     * each can make the text a reader sees differ from the text a
     * signature covers, and no provider sends one.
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
        // A NUL is how UTF-16 and UTF-32 show in bytes that still pass as UTF-8.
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
            // The bytes are UTF-8, so a declaration naming anything else would have the parser read them as other text than was scanned here.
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
        // No flag that loads a DTD, substitutes entities or follows an include is ever given.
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
     * An element's child elements, in order.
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
     * An element's child elements by name, each name written
     * `{namespace}name` as name() writes it.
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

    /** A name as childElementsByName() keys it. */
    public static function name(SamlNamespace $namespace, string $name): string
    {
        return '{' . $namespace->value . '}' . $name;
    }

    /** Whether an element holds nothing between its child elements but white space. */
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

    /** An element's text, without the white space around it. */
    public static function text(DOMElement $element): string
    {
        return trim(
            string: $element->textContent,
            characters: self::WHITE_SPACE,
        );
    }

    /** The bytes an element's base64 text holds, white space within it passed over; null when it is not base64, or holds nothing. */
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
     * An element in exclusive canonical form, comments left out, with
     * `$inclusivePrefixes` treated as inclusive; null when libxml cannot
     * write it, such as for a namespace declared with a relative or
     * malformed URI, which canonical XML forbids. libxml's own messages
     * are kept from PHP's warnings, so a document an attacker shaped
     * that way is refused, never a warning.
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

    /** Text as XML holds it, in an element or in an attribute's quotes. */
    public static function escaped(string $text): string
    {
        return htmlspecialchars(
            string: $text,
            flags: ENT_QUOTES | ENT_XML1,
            encoding: 'UTF-8',
        );
    }

    /** A time as SAML writes one, in Unix seconds; null when it is not one. */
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

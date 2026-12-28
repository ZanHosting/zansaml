<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml;

use DOMElement;
use DOMXPath;
use ZanHosting\ZanSaml\_dto\SamlAssertion;
use ZanHosting\ZanSaml\_dto\SamlExpectedResponse;
use ZanHosting\ZanSaml\_enum\SamlFailure;
use ZanHosting\ZanSaml\_enum\SamlNamespace;
use function array_diff_key;
use function base64_decode;
use function count;
use function min;
use function preg_replace;
use function str_starts_with;
use function strlen;

/**
 * Validates and parses a SAML 2.0 Response posted through the browser.
 * Accepts only one strict shape: a response containing exactly one direct
 * child assertion, with a signature directly inside the response, directly
 * inside the assertion, or both—and nowhere else. Every present signature must
 * verify against the provider's trusted keys. All user data is then read by
 * walking down from the verified assertion rather than searching the document,
 * preventing XML signature wrapping attacks.
 */
final class SamlResponse
{
    /** Maximum accepted response XML size in bytes. Real responses are typically a few KB to tens of KB. */
    public const int LONGEST_BYTES = 262_144;

    /** Maximum accepted base64 form field size (allows for 4/3 expansion plus line breaks). */
    public const int LONGEST_POSTED_BYTES = (self::LONGEST_BYTES * 3) / 2;

    private const string SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';

    private const string BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';

    private const string ASSERTION = '{urn:oasis:names:tc:SAML:2.0:assertion}Assertion';

    private const string ISSUER = '{urn:oasis:names:tc:SAML:2.0:assertion}Issuer';

    private const string SIGNATURE = '{http://www.w3.org/2000/09/xmldsig#}Signature';

    private const string STATUS = '{urn:oasis:names:tc:SAML:2.0:protocol}Status';

    private const string SUBJECT = '{urn:oasis:names:tc:SAML:2.0:assertion}Subject';

    private const string CONDITIONS = '{urn:oasis:names:tc:SAML:2.0:assertion}Conditions';

    private const string AUTHN_STATEMENT = '{urn:oasis:names:tc:SAML:2.0:assertion}AuthnStatement';

    private const string ATTRIBUTE_STATEMENT = '{urn:oasis:names:tc:SAML:2.0:assertion}AttributeStatement';

    private const string NAME_ID = '{urn:oasis:names:tc:SAML:2.0:assertion}NameID';

    private const string SUBJECT_CONFIRMATION = '{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmation';

    private const string AUDIENCE_RESTRICTION = '{urn:oasis:names:tc:SAML:2.0:assertion}AudienceRestriction';

    /** Allowed direct child elements of a Response. */
    private const array RESPONSE_PARTS = [
        self::ISSUER => true,
        self::SIGNATURE => true,
        '{urn:oasis:names:tc:SAML:2.0:protocol}Extensions' => true,
        self::STATUS => true,
        self::ASSERTION => true,
    ];

    /** Allowed direct child elements of an Assertion; statements not listed above are ignored. */
    private const array ASSERTION_PARTS = [
        self::ISSUER => true,
        self::SIGNATURE => true,
        self::SUBJECT => true,
        self::CONDITIONS => true,
        '{urn:oasis:names:tc:SAML:2.0:assertion}Advice' => true,
        self::AUTHN_STATEMENT => true,
        self::ATTRIBUTE_STATEMENT => true,
        '{urn:oasis:names:tc:SAML:2.0:assertion}AuthzDecisionStatement' => true,
        '{urn:oasis:names:tc:SAML:2.0:assertion}Statement' => true,
    ];

    /** Supported Condition elements; any unknown condition rejects the assertion as SAML requires. */
    private const array CONDITIONS_PARTS = [
        self::AUDIENCE_RESTRICTION => true,
        '{urn:oasis:names:tc:SAML:2.0:assertion}OneTimeUse' => true,
        '{urn:oasis:names:tc:SAML:2.0:assertion}ProxyRestriction' => true,
    ];

    private function __construct() {}

    /**
     * Verifies a base64-encoded `SAMLResponse` form field and returns its
     * assertion, or a SamlFailure explaining why it was rejected.
     */
    public static function verify(
        string $samlResponse,
        SamlExpectedResponse $expected,
    ): SamlAssertion|SamlFailure {
        if (strlen(string: $samlResponse) > self::LONGEST_POSTED_BYTES) {
            return SamlFailure::TOO_LONG;
        }
        $compact = preg_replace(
            pattern: '/[ \t\r\n]+/',
            replacement: '',
            subject: $samlResponse,
        );
        $xml = $compact === null
            ? false
            : base64_decode(
                string: $compact,
                strict: true,
            );
        if ($xml === false) {
            return SamlFailure::NOT_BASE64;
        }
        return self::verifyXml(xml: $xml, expected: $expected);
    }

    /**
     * Verifies raw SAML response XML and returns its assertion, or a SamlFailure.
     *
     * @internal
     */
    public static function verifyXml(
        string $xml,
        SamlExpectedResponse $expected,
    ): SamlAssertion|SamlFailure {
        $document = SamlXml::read(
            xml: $xml,
            longestBytes: self::LONGEST_BYTES,
            elementsAndTextOnly: true,
        );
        if ($document instanceof SamlFailure) {
            return $document;
        }
        /** @var DOMElement $response read() answers only a document that has one. */
        $response = $document->documentElement;
        $isAResponse =
            SamlXml::is(
                element: $response,
                namespace: SamlNamespace::PROTOCOL,
                name: 'Response',
            )
            && $response->getAttribute(qualifiedName: 'Version') === '2.0';
        if (!$isAResponse) {
            return SamlFailure::NOT_A_RESPONSE;
        }

        // Single pass over the document to reject forbidden elements and duplicate IDs.
        $signatureCount = 0;
        $assertionCount = 0;
        $ids = [];
        $elements = new DOMXPath(document: $document)->query(expression: '//*');
        foreach ($elements === false ? [] : $elements as $element) {
            /** @var DOMElement $element */
            $namespace = $element->namespaceURI;
            $name = $element->localName;
            if (
                $namespace === SamlNamespace::SIGNATURE->value
                && $name === 'Signature'
            ) {
                $signatureCount++;
            }
            if ($namespace === SamlNamespace::ASSERTION->value) {
                if ($name === 'Assertion') {
                    $assertionCount++;
                }
                if (str_starts_with(haystack: $name, needle: 'Encrypted')) {
                    return SamlFailure::ENCRYPTED;
                }
            }
            $id = $element->getAttribute(qualifiedName: 'ID');
            if ($id !== '') {
                if (isset($ids[$id])) {
                    return SamlFailure::DUPLICATE_ID;
                }
                $ids[$id] = true;
            }
        }

        $responseParts = SamlXml::childElementsByName(parent: $response);
        $statuses = $responseParts[self::STATUS] ?? [];
        $responseShaped =
            array_diff_key($responseParts, self::RESPONSE_PARTS)
                === []
            && count(value: $statuses) === 1
            && count(value: $responseParts[self::ISSUER] ?? []) <= 1;
        if (!$responseShaped) {
            return SamlFailure::NOT_A_RESPONSE;
        }
        if (!self::succeeded(status: $statuses[0])) {
            return SamlFailure::PROVIDER_REFUSED;
        }
        $assertions = $responseParts[self::ASSERTION] ?? [];
        if ($assertionCount !== 1 || count(value: $assertions) !== 1) {
            return SamlFailure::ASSERTION_COUNT;
        }
        $assertion = $assertions[0];
        $assertionParts = SamlXml::childElementsByName(parent: $assertion);
        $responseSignatures = $responseParts[self::SIGNATURE] ?? [];
        $assertionSignatures = $assertionParts[self::SIGNATURE] ?? [];
        $inPlace =
            count(value: $responseSignatures)
            + count(
                value: $assertionSignatures,
            );
        if ($signatureCount === 0) {
            return SamlFailure::NOT_SIGNED;
        }
        $placed =
            $signatureCount === $inPlace
            && count(value: $responseSignatures) <= 1
            && count(value: $assertionSignatures) <= 1;
        if (!$placed) {
            return SamlFailure::SIGNATURE_PLACEMENT;
        }
        // Verify the response signature first because it covers the assertion with its own signature still embedded.
        foreach ([...$responseSignatures, ...$assertionSignatures] as $signature) {
            $failure = SamlSignature::failureOf(
                signature: $signature,
                trustedKeys: $expected->identityProviderKeys,
            );
            if ($failure !== null) {
                return $failure;
            }
        }

        // From this point on, read only descendants of the verified elements.
        return self::read(
            response: $response,
            responseParts: $responseParts,
            assertion: $assertion,
            expected: $expected,
        );
    }

    /**
     * Extracts and validates the verified assertion against expected response values.
     *
     * @param array<string, list<DOMElement>> $responseParts
     */
    private static function read(
        DOMElement $response,
        array $responseParts,
        DOMElement $assertion,
        SamlExpectedResponse $expected,
    ): SamlAssertion|SamlFailure {
        // Re-read child elements because any enveloped assertion signature has been removed.
        $parts = SamlXml::childElementsByName(parent: $assertion);
        $issuers = $parts[self::ISSUER] ?? [];
        $subjects = $parts[self::SUBJECT] ?? [];
        $conditions = $parts[self::CONDITIONS] ?? [];
        $authnStatements = $parts[self::AUTHN_STATEMENT] ?? [];
        $id = $assertion->getAttribute(qualifiedName: 'ID');
        $shaped =
            array_diff_key($parts, self::ASSERTION_PARTS) === []
            && $assertion->getAttribute(qualifiedName: 'Version') === '2.0'
            && $id !== ''
            && count(value: $issuers) === 1
            && count(value: $subjects) === 1
            && count(value: $conditions) === 1
            && $authnStatements !== [];
        if (!$shaped) {
            return SamlFailure::ASSERTION_SHAPE;
        }
        $namedIssuers = [...$issuers, ...($responseParts[self::ISSUER] ?? [])];
        foreach ($namedIssuers as $issuer) {
            if (
                SamlXml::text(element: $issuer)
                !== $expected->identityProviderEntityId
            ) {
                return SamlFailure::ISSUER;
            }
        }
        // On an assertion-only signature, Response attributes are unsigned and can only cause rejection;
        // the signed Destination/InResponseTo checks live inside SubjectConfirmationData.
        $sentElsewhere =
            $response->hasAttribute(qualifiedName: 'Destination')
            && $response->getAttribute(qualifiedName: 'Destination')
                !== $expected->assertionConsumerServiceUrl;
        if ($sentElsewhere) {
            return SamlFailure::DESTINATION;
        }
        $answersAnother =
            $response->hasAttribute(qualifiedName: 'InResponseTo')
            && $response->getAttribute(qualifiedName: 'InResponseTo')
                !== $expected->requestId;
        if ($answersAnother) {
            return SamlFailure::IN_RESPONSE_TO;
        }

        $subjectParts = SamlXml::childElementsByName(parent: $subjects[0]);
        $nameIds = $subjectParts[self::NAME_ID] ?? [];
        $nameId = count(value: $nameIds) === 1
            ? SamlXml::text(
                element: $nameIds[0],
            )
            : '';
        $confirmations = $subjectParts[self::SUBJECT_CONFIRMATION] ?? [];
        if ($nameId === '' || $confirmations === []) {
            return SamlFailure::SUBJECT;
        }
        // One valid confirmation suffices; if none succeeds, report the first failure.
        $confirmedUntil = SamlFailure::SUBJECT;
        foreach ($confirmations as $index => $confirmation) {
            $confirmed = self::bearerConfirmedUntil(
                confirmation: $confirmation,
                expected: $expected,
            );
            if (!$confirmed instanceof SamlFailure) {
                $confirmedUntil = $confirmed;
                break;
            }
            if ($index === 0) {
                $confirmedUntil = $confirmed;
            }
        }
        if ($confirmedUntil instanceof SamlFailure) {
            return $confirmedUntil;
        }

        $validUntil = self::conditionsHoldUntil(
            conditions: $conditions[0],
            expected: $expected,
        );
        if ($validUntil instanceof SamlFailure) {
            return $validUntil;
        }

        $authnStatement = $authnStatements[0];
        $authenticatedAt = SamlXml::time(
            written: $authnStatement->getAttribute(
                qualifiedName: 'AuthnInstant',
            ),
        );
        if ($authenticatedAt === null) {
            return SamlFailure::TIME_FORMAT;
        }
        $sessionIndex = $authnStatement->getAttribute(
            qualifiedName: 'SessionIndex',
        );
        $nameIdFormat = $nameIds[0]->getAttribute(qualifiedName: 'Format');
        return new SamlAssertion(
            id: $id,
            nameId: $nameId,
            nameIdFormat: $nameIdFormat === ''
                ? null
                : $nameIdFormat,
            attributes: self::attributes(
                statements: $parts[self::ATTRIBUTE_STATEMENT] ?? [],
            ),
            authenticatedAt: $authenticatedAt,
            authenticationContext: self::authenticationContext(
                authnStatement: $authnStatement,
            ),
            sessionIndex: $sessionIndex === '' ? null : $sessionIndex,
            expiresAt: $validUntil === null
                ? $confirmedUntil
                : min(
                    $confirmedUntil,
                    $validUntil,
                ),
        );
    }

    /** Whether a response's status says the provider signed the person in. */
    private static function succeeded(DOMElement $status): bool
    {
        $codes = SamlXml::childElementsByName(parent: $status)[SamlXml::name(
            namespace: SamlNamespace::PROTOCOL,
            name: 'StatusCode',
        )] ?? [];
        return (
            count(value: $codes) === 1
                && $codes[0]->getAttribute(qualifiedName: 'Value')
                === self::SUCCESS
        );
    }

    /**
     * Until when a subject confirmation confirms the person as the bearer
     * of an answer to our request, delivered to our address, Unix
     * seconds; else why it does not.
     */
    private static function bearerConfirmedUntil(
        DOMElement $confirmation,
        SamlExpectedResponse $expected,
    ): int|SamlFailure {
        $data = SamlXml::childElementsByName(
            parent: $confirmation,
        )[SamlXml::name(
            namespace: SamlNamespace::ASSERTION,
            name: 'SubjectConfirmationData',
        )] ?? [];
        $isBearer =
            $confirmation->getAttribute(qualifiedName: 'Method')
                === self::BEARER
            && count(value: $data) === 1;
        if (!$isBearer) {
            return SamlFailure::SUBJECT;
        }
        if (
            $data[0]->getAttribute(qualifiedName: 'Recipient')
            !== $expected->assertionConsumerServiceUrl
        ) {
            return SamlFailure::DESTINATION;
        }
        if (
            $data[0]->getAttribute(qualifiedName: 'InResponseTo')
            !== $expected->requestId
        ) {
            return SamlFailure::IN_RESPONSE_TO;
        }
        // A bearer's confirmation must say when it ends.
        $until = SamlXml::time(
            written: $data[0]->getAttribute(qualifiedName: 'NotOnOrAfter'),
        );
        if ($until === null) {
            return SamlFailure::TIME_FORMAT;
        }
        $window = self::windowFailure(
            element: $data[0],
            until: $until,
            expected: $expected,
        );
        return $window ?? $until;
    }

    /**
     * Until when an assertion's conditions hold, Unix seconds, or null
     * when they set no end; else why they do not hold: outside their
     * time, not for us, or of a kind not known here.
     */
    private static function conditionsHoldUntil(
        DOMElement $conditions,
        SamlExpectedResponse $expected,
    ): int|SamlFailure|null {
        $parts = SamlXml::childElementsByName(parent: $conditions);
        if (array_diff_key($parts, self::CONDITIONS_PARTS) !== []) {
            return SamlFailure::CONDITION;
        }
        $until = null;
        if ($conditions->hasAttribute(qualifiedName: 'NotOnOrAfter')) {
            $until = SamlXml::time(
                written: $conditions->getAttribute(
                    qualifiedName: 'NotOnOrAfter',
                ),
            );
            if ($until === null) {
                return SamlFailure::TIME_FORMAT;
            }
        }
        $window = self::windowFailure(
            element: $conditions,
            until: $until,
            expected: $expected,
        );
        if ($window !== null) {
            return $window;
        }
        // Every restriction must name us; within one, any of its audiences may.
        $restrictions = $parts[self::AUDIENCE_RESTRICTION] ?? [];
        if ($restrictions === []) {
            return SamlFailure::AUDIENCE;
        }
        foreach ($restrictions as $restriction) {
            $namesUs = false;
            foreach (SamlXml::childElements(parent: $restriction) as $audience) {
                $namesUs =
                    $namesUs
                    || (
                        SamlXml::is(
                            element: $audience,
                            namespace: SamlNamespace::ASSERTION,
                            name: 'Audience',
                        )
                        && SamlXml::text(element: $audience)
                        === $expected->serviceProviderEntityId
                    );
            }
            if (!$namesUs) {
                return SamlFailure::AUDIENCE;
            }
        }
        return $until;
    }

    /**
     * Why now is outside the time an element sets with its NotBefore
     * attribute and the end `$until` already read from it, the clock
     * allowance given either way; null when now is within it.
     */
    private static function windowFailure(
        DOMElement $element,
        ?int $until,
        SamlExpectedResponse $expected,
    ): ?SamlFailure {
        if ($element->hasAttribute(qualifiedName: 'NotBefore')) {
            $from = SamlXml::time(
                written: $element->getAttribute(qualifiedName: 'NotBefore'),
            );
            if ($from === null) {
                return SamlFailure::TIME_FORMAT;
            }
            if ($expected->now + $expected->clockAllowance < $from) {
                return SamlFailure::NOT_YET_VALID;
            }
        }
        $ended =
            $until !== null
            && $expected->now - $expected->clockAllowance >= $until;
        return $ended ? SamlFailure::EXPIRED : null;
    }

    /**
     * The attributes of an assertion's attribute statements: each one's
     * values in order, by its Name; one named twice keeps all its values.
     *
     * @param list<DOMElement> $statements
     *
     * @return array<string, list<string>>
     */
    private static function attributes(array $statements): array
    {
        $attributes = [];
        foreach ($statements as $statement) {
            foreach (SamlXml::childElements(parent: $statement) as $attribute) {
                $name = $attribute->getAttribute(qualifiedName: 'Name');
                $isNamed =
                    $name !== ''
                    && SamlXml::is(
                        element: $attribute,
                        namespace: SamlNamespace::ASSERTION,
                        name: 'Attribute',
                    );
                if (!$isNamed) {
                    continue;
                }
                $attributes[$name] ??= [];
                foreach (SamlXml::childElements(parent: $attribute) as $value) {
                    if (SamlXml::is(
                        element: $value,
                        namespace: SamlNamespace::ASSERTION,
                        name: 'AttributeValue',
                    )) {
                        $attributes[$name][] = SamlXml::text(element: $value);
                    }
                }
            }
        }
        return $attributes;
    }

    /** How the person signed in, as the statement's context class names it; null when it names none. */
    private static function authenticationContext(DOMElement $authnStatement): ?string
    {
        $contexts = SamlXml::childElementsByName(
            parent: $authnStatement,
        )[SamlXml::name(
            namespace: SamlNamespace::ASSERTION,
            name: 'AuthnContext',
        )] ?? [];
        $classes = $contexts === []
            ? []
            : SamlXml::childElementsByName(
                parent: $contexts[0],
            )[SamlXml::name(
                namespace: SamlNamespace::ASSERTION,
                name: 'AuthnContextClassRef',
            )] ?? [];
        $class = $classes === [] ? '' : SamlXml::text(element: $classes[0]);
        return $class === '' ? null : $class;
    }
}

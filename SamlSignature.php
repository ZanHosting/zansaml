<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml;

use DOMDocument;
use DOMElement;
use DOMNode;
use OpenSSLAsymmetricKey;
use RuntimeException;
use ZanHosting\ZanCrypto\JoseEcdsa;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanCrypto\x509\X509PublicKey;
use ZanHosting\ZanSaml\_enum\SamlFailure;
use ZanHosting\ZanSaml\_enum\SamlNamespace;
use ZanHosting\ZanSaml\_enum\SamlSignatureAlgorithm;
use function base64_encode;
use function count;
use function hash;
use function hash_equals;
use function openssl_sign;
use function openssl_verify;
use function preg_match;
use function preg_split;
use function strlen;
use const OPENSSL_ALGO_SHA256;
use const PREG_SPLIT_NO_EMPTY;

/**
 * The one XML signature SAML needs, made and checked: a signature that
 * sits directly inside the element it signs, points at it by its ID, and
 * signs it whole, over exclusive canonicalization and SHA-256, with RSA
 * or ECDSA. XML Signature allows far more (other transforms, references
 * to other places, several references, keys carried in the signature);
 * none of that is taken, because that breadth is where the known SAML
 * bypasses live. The key is always one the caller trusts already: a key
 * or certificate carried in the signature itself is never read.
 */
final class SamlSignature
{
    private const string ENVELOPED_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

    private const string SHA256_DIGEST = 'http://www.w3.org/2001/04/xmlenc#sha256';

    /** The namespace XML Signature 1.1 added, which names an EC key's value. */
    private const string SIGNATURE_1_1 = 'http://www.w3.org/2009/xmldsig11#';

    /** A prefix an InclusiveNamespaces list may name, or its word for the default namespace. */
    private const string PREFIX_PATTERN = '/^(?:#default|[A-Za-z_][A-Za-z0-9._-]*)$/D';

    private function __construct() {}

    /**
     * Check the signature `$signature`, which sits directly inside the
     * element it must sign, against the keys the caller trusts. Null when
     * one of them made it over exactly that element; else the first check
     * it fails. The signature is taken out of the element in the checking
     * (that is what "enveloped" means: it signs the element without
     * itself), so afterwards the element is as it was signed.
     *
     * @param list<X509PublicKey> $trustedKeys
     */
    public static function failureOf(
        DOMElement $signature,
        array $trustedKeys,
    ): ?SamlFailure {
        $signed = $signature->parentNode;
        $parts = SamlXml::childElements(parent: $signature);
        $partCount = count(value: $parts);
        $shaped =
            $signed instanceof DOMElement
            && ($partCount === 2 || $partCount === 3)
            && self::isPart(element: $parts[0], name: 'SignedInfo')
            && self::isPart(element: $parts[1], name: 'SignatureValue')
            && (
                $partCount === 2
                || self::isPart(element: $parts[2], name: 'KeyInfo')
            )
            && SamlXml::holdsOnlyElements(parent: $signature);
        if (!$shaped) {
            return SamlFailure::SIGNATURE_SHAPE;
        }
        // Never read, and outside what is signed: it may still hold only a signature's own elements, so nothing of SAML's hides in it.
        $keyInfoElements = $partCount === 3
            ? $parts[2]->getElementsByTagName(
                qualifiedName: '*',
            )
            : [];
        foreach ($keyInfoElements as $element) {
            if (
                $element->namespaceURI !== SamlNamespace::SIGNATURE->value
                && $element->namespaceURI !== self::SIGNATURE_1_1
            ) {
                return SamlFailure::SIGNATURE_SHAPE;
            }
        }
        [$signedInfo, $signatureValue] = $parts;
        $signedInfoParts = SamlXml::childElements(parent: $signedInfo);
        $signedInfoShaped =
            count(value: $signedInfoParts) === 3
            && self::isPart(
                element: $signedInfoParts[0],
                name: 'CanonicalizationMethod',
            )
            && self::isPart(
                element: $signedInfoParts[1],
                name: 'SignatureMethod',
            )
            && self::isPart(element: $signedInfoParts[2], name: 'Reference')
            && SamlXml::holdsOnlyElements(parent: $signedInfo);
        if (!$signedInfoShaped) {
            return SamlFailure::SIGNATURE_SHAPE;
        }
        [$canonicalizationMethod, $signatureMethod, $reference] = $signedInfoParts;
        $referenceParts = SamlXml::childElements(parent: $reference);
        $referenceShaped =
            count(value: $referenceParts) === 3
            && self::isPart(element: $referenceParts[0], name: 'Transforms')
            && self::isPart(element: $referenceParts[1], name: 'DigestMethod')
            && self::isPart(element: $referenceParts[2], name: 'DigestValue')
            && SamlXml::holdsOnlyElements(parent: $reference);
        $transforms = $referenceShaped
            ? SamlXml::childElements(
                parent: $referenceParts[0],
            )
            : [];
        $transformsShaped =
            count(value: $transforms) === 2
            && self::isPart(element: $transforms[0], name: 'Transform')
            && self::isPart(element: $transforms[1], name: 'Transform')
            && SamlXml::holdsOnlyElements(parent: $referenceParts[0]);
        if (!$transformsShaped) {
            return SamlFailure::SIGNATURE_SHAPE;
        }
        [, $digestMethod, $digestValue] = $referenceParts;
        [$envelopedTransform, $canonicalizationTransform] = $transforms;

        $algorithm = SamlSignatureAlgorithm::tryFrom(
            value: $signatureMethod->getAttribute(qualifiedName: 'Algorithm'),
        );
        $signedInfoPrefixes =
            self::inclusivePrefixes(
                canonicalization: $canonicalizationMethod,
            );
        $signedPrefixes =
            self::inclusivePrefixes(
                canonicalization: $canonicalizationTransform,
            );
        $algorithmsTaken =
            $algorithm !== null
            && $signedInfoPrefixes !== null
            && $signedPrefixes !== null
            && SamlXml::childElements(parent: $signatureMethod) === []
            && $envelopedTransform->getAttribute(qualifiedName: 'Algorithm')
                === self::ENVELOPED_SIGNATURE
            && SamlXml::childElements(parent: $envelopedTransform) === []
            && $digestMethod->getAttribute(qualifiedName: 'Algorithm')
                === self::SHA256_DIGEST
            && SamlXml::childElements(parent: $digestMethod) === [];
        if (!$algorithmsTaken) {
            return SamlFailure::ALGORITHM;
        }

        // The element signed is the one the signature sits in, by position; its ID is only compared, never looked up.
        $signedId = $signed->getAttribute(qualifiedName: 'ID');
        $pointsAtItsElement =
            $signedId !== ''
            && $reference->getAttribute(qualifiedName: 'URI')
                === '#'
                    . $signedId;
        if (!$pointsAtItsElement) {
            return SamlFailure::REFERENCE;
        }
        $digest = SamlXml::base64(element: $digestValue);
        $signatureBytes = SamlXml::base64(element: $signatureValue);
        if ($digest === null || $signatureBytes === null) {
            return SamlFailure::SIGNATURE_SHAPE;
        }

        // Canonical while still in place, where its namespaces are in scope; then out it comes.
        $canonicalSignedInfo = SamlXml::canonical(
            element: $signedInfo,
            inclusivePrefixes: $signedInfoPrefixes,
        );
        $signed->removeChild(child: $signature);
        $canonicalSigned = SamlXml::canonical(
            element: $signed,
            inclusivePrefixes: $signedPrefixes,
        );
        if ($canonicalSignedInfo === null || $canonicalSigned === null) {
            return SamlFailure::NOT_XML;
        }
        $digestMatches = hash_equals(
            known_string: hash(
                algo: 'sha256',
                data: $canonicalSigned,
                binary: true,
            ),
            user_string: $digest,
        );
        if (!$digestMatches) {
            return SamlFailure::DIGEST_MISMATCH;
        }
        foreach ($trustedKeys as $key) {
            $made = self::keyMade(
                key: $key,
                algorithm: $algorithm,
                signature: $signatureBytes,
                signed: $canonicalSignedInfo,
            );
            if ($made) {
                return null;
            }
        }
        return SamlFailure::SIGNATURE_INVALID;
    }

    /**
     * Sign `$element` in place: its signature goes in directly under it,
     * before `$before` (SAML's schema wants it right after the issuer), or
     * last when there is none. The element must carry an ID. With
     * `$certificateDer`, the signature carries that certificate, for a
     * reader that wants to see which key signed.
     */
    public static function sign(
        DOMElement $element,
        ?DOMNode $before,
        OpenSSLAsymmetricKey $privateKey,
        X509KeyType $keyType,
        ?string $certificateDer = null,
    ): void {
        $document = $element->ownerDocument ?? throw new RuntimeException(
            message: 'An element to sign belongs to a document.',
        );
        $id = $element->getAttribute(qualifiedName: 'ID');
        if ($id === '') {
            throw new RuntimeException(
                message: 'An element to sign carries an ID.',
            );
        }
        $canonical = SamlXml::canonical(element: $element);
        if ($canonical === null) {
            throw new RuntimeException(
                message: 'The element to sign could not be canonicalized.',
            );
        }
        $algorithm = SamlSignatureAlgorithm::of(keyType: $keyType);
        $exclusive = SamlNamespace::EXCLUSIVE_CANONICALIZATION->value;
        $signature = self::signatureElement(
            document: $document,
            name: 'Signature',
        );
        $signedInfo = self::signatureElement(
            document: $document,
            name: 'SignedInfo',
        );
        $reference = self::signatureElement(
            document: $document,
            name: 'Reference',
            attributes: ['URI' => '#' . $id],
        );
        $transforms = self::signatureElement(
            document: $document,
            name: 'Transforms',
        );
        $transforms->appendChild(
            node: self::signatureElement(
                document: $document,
                name: 'Transform',
                attributes: ['Algorithm' => self::ENVELOPED_SIGNATURE],
            ),
        );
        $transforms->appendChild(
            node: self::signatureElement(
                document: $document,
                name: 'Transform',
                attributes: ['Algorithm' => $exclusive],
            ),
        );
        $reference->appendChild(node: $transforms);
        $reference->appendChild(
            node: self::signatureElement(
                document: $document,
                name: 'DigestMethod',
                attributes: ['Algorithm' => self::SHA256_DIGEST],
            ),
        );
        $reference->appendChild(
            node: self::signatureElement(
                document: $document,
                name: 'DigestValue',
                text: base64_encode(
                    string: hash(
                        algo: 'sha256',
                        data: $canonical,
                        binary: true,
                    ),
                ),
            ),
        );
        $signedInfo->appendChild(
            node: self::signatureElement(
                document: $document,
                name: 'CanonicalizationMethod',
                attributes: ['Algorithm' => $exclusive],
            ),
        );
        $signedInfo->appendChild(
            node: self::signatureElement(
                document: $document,
                name: 'SignatureMethod',
                attributes: ['Algorithm' => $algorithm->value],
            ),
        );
        $signedInfo->appendChild(node: $reference);
        $signatureValue = self::signatureElement(
            document: $document,
            name: 'SignatureValue',
        );
        $signature->appendChild(node: $signedInfo);
        $signature->appendChild(node: $signatureValue);
        if ($certificateDer !== null) {
            $keyInfo = self::signatureElement(
                document: $document,
                name: 'KeyInfo',
            );
            $x509Data = self::signatureElement(
                document: $document,
                name: 'X509Data',
            );
            $x509Data->appendChild(
                node: self::signatureElement(
                    document: $document,
                    name: 'X509Certificate',
                    text: base64_encode(string: $certificateDer),
                ),
            );
            $keyInfo->appendChild(node: $x509Data);
            $signature->appendChild(node: $keyInfo);
        }
        $element->insertBefore(node: $signature, child: $before);
        // In place, as a reader canonicalizes it.
        $canonicalSignedInfo = SamlXml::canonical(element: $signedInfo);
        if ($canonicalSignedInfo === null) {
            throw new RuntimeException(
                message: 'The signature could not be canonicalized.',
            );
        }
        $signatureValue->textContent = base64_encode(
            string: self::signatureOver(
                signed: $canonicalSignedInfo,
                privateKey: $privateKey,
                keyType: $keyType,
            ),
        );
    }

    /**
     * A signature over `$signed` as XML Signature writes one: RSA's as
     * OpenSSL gives it; ECDSA's as its two numbers side by side, each the
     * width of the curve.
     */
    public static function signatureOver(
        string $signed,
        OpenSSLAsymmetricKey $privateKey,
        X509KeyType $keyType,
    ): string {
        $signature = '';
        $made = openssl_sign(
            data: $signed,
            signature: $signature,
            private_key: $privateKey,
            algorithm: OPENSSL_ALGO_SHA256,
        );
        if (!$made) {
            throw new RuntimeException(message: 'OpenSSL could not sign.');
        }
        if ($keyType->isRsa()) {
            return $signature;
        }
        $sideBySide = JoseEcdsa::derToJose(
            der: $signature,
            expectedSize: self::ecdsaSignatureLength(keyType: $keyType),
        );
        return $sideBySide !== ''
            ? $sideBySide
            : throw new RuntimeException(
                message: 'OpenSSL gave an ECDSA signature that does not read.',
            );
    }

    /** Whether `$key` made `$signature` over `$signed` by `$algorithm`, which must suit the key: RSA for an RSA key, ECDSA for an EC one. */
    public static function keyMade(
        X509PublicKey $key,
        SamlSignatureAlgorithm $algorithm,
        string $signature,
        string $signed,
    ): bool {
        $keyType = $key->type;
        // XML Signature has no ML-DSA algorithm a partner could sign with.
        if (
            $keyType === null
            || $keyType->isMlDsa()
            || $keyType->isRsa() !== $algorithm->isRsa()
        ) {
            return false;
        }
        if (!$keyType->isRsa()) {
            // Side by side on the wire; OpenSSL takes the two numbers as DER.
            $signature = strlen(string: $signature)
            === self::ecdsaSignatureLength(keyType: $keyType)
                ? JoseEcdsa::joseToDer(raw: $signature)
                : '';
            if ($signature === '') {
                return false;
            }
        }
        return (
            openssl_verify(
                data: $signed,
                signature: $signature,
                public_key: $key->opensslKey,
                algorithm: OPENSSL_ALGO_SHA256,
            ) === 1
        );
    }

    /** The length of an ECDSA signature written side by side: twice the curve's width. */
    private static function ecdsaSignatureLength(X509KeyType $keyType): int
    {
        return match ($keyType) {
            X509KeyType::EC_P384 => 96,
            X509KeyType::EC_P521 => 132,
            default => 64,
        };
    }

    /**
     * An element of XML Signature's, prefixed `ds`, with its attributes and text.
     *
     * @param array<string, string> $attributes
     */
    private static function signatureElement(
        DOMDocument $document,
        string $name,
        array $attributes = [],
        string $text = '',
    ): DOMElement {
        $element = $document->createElementNS(
            namespace: SamlNamespace::SIGNATURE->value,
            qualifiedName: 'ds:' . $name,
            value: $text,
        );
        foreach ($attributes as $attribute => $value) {
            $element->setAttribute(qualifiedName: $attribute, value: $value);
        }
        return $element;
    }

    private static function isPart(DOMElement $element, string $name): bool
    {
        return SamlXml::is(
            element: $element,
            namespace: SamlNamespace::SIGNATURE,
            name: $name,
        );
    }

    /**
     * The prefixes an exclusive canonicalization is told to treat as
     * inclusive (its InclusiveNamespaces PrefixList, which Okta among
     * others sends); none for a plain one. Null when `$canonicalization`
     * names another algorithm, or holds anything else.
     *
     * @return list<string>|null
     */
    private static function inclusivePrefixes(DOMElement $canonicalization): ?array
    {
        $isExclusive =
            $canonicalization->getAttribute(
                qualifiedName: 'Algorithm',
            ) === SamlNamespace::EXCLUSIVE_CANONICALIZATION->value;
        $children = SamlXml::childElements(parent: $canonicalization);
        $plain =
            $isExclusive
            && SamlXml::holdsOnlyElements(parent: $canonicalization);
        if (!$plain || count(value: $children) > 1) {
            return null;
        }
        if ($children === []) {
            return [];
        }
        $isPrefixList =
            SamlXml::is(
                element: $children[0],
                namespace: SamlNamespace::EXCLUSIVE_CANONICALIZATION,
                name: 'InclusiveNamespaces',
            )
            && SamlXml::childElements(parent: $children[0]) === [];
        if (!$isPrefixList) {
            return null;
        }
        $prefixes = preg_split(
            pattern: '/[ \t\r\n]+/',
            subject: $children[0]->getAttribute(qualifiedName: 'PrefixList'),
            flags: PREG_SPLIT_NO_EMPTY,
        );
        if ($prefixes === false) {
            return null;
        }
        foreach ($prefixes as $prefix) {
            if (
                preg_match(
                    pattern: self::PREFIX_PATTERN,
                    subject: $prefix,
                ) !== 1
            ) {
                return null;
            }
        }
        return $prefixes;
    }
}

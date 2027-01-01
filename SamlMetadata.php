<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml;

use DOMElement;
use ZanHosting\ZanCrypto\x509\X509Certificate;
use ZanHosting\ZanSaml\_dto\SamlIdentityProvider;
use ZanHosting\ZanSaml\_enum\SamlBinding;
use ZanHosting\ZanSaml\_enum\SamlFailure;
use ZanHosting\ZanSaml\_enum\SamlNamespace;
use function base64_encode;
use function count;
use function in_array;
use function preg_split;
use function trim;
use const PREG_SPLIT_NO_EMPTY;

/**
 * Reads and writes SAML 2.0 metadata used to configure a connection.
 * Provider metadata describes its sign-on URLs and signing certificates;
 * service provider metadata describes our entity ID, ACS URLs, and signing
 * certificate. Provider metadata signatures are not verified because whoever
 * supplies the metadata is the trusted source for it.
 */
final class SamlMetadata
{
    /** Maximum accepted metadata size in bytes. Typical metadata is a few KB; some carry several large certificates. */
    public const int LONGEST_BYTES = 1_048_576;

    private const string SAML_2_PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';

    private const string ENTITY_DESCRIPTOR = '{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor';

    private const string IDENTITY_PROVIDER_DESCRIPTOR = '{urn:oasis:names:tc:SAML:2.0:metadata}IDPSSODescriptor';

    private const string KEY_DESCRIPTOR = '{urn:oasis:names:tc:SAML:2.0:metadata}KeyDescriptor';

    private const string SIGN_ON_SERVICE = '{urn:oasis:names:tc:SAML:2.0:metadata}SingleSignOnService';

    private const string KEY_INFO = '{http://www.w3.org/2000/09/xmldsig#}KeyInfo';

    private const string X509_DATA = '{http://www.w3.org/2000/09/xmldsig#}X509Data';

    private const string X509_CERTIFICATE = '{http://www.w3.org/2000/09/xmldsig#}X509Certificate';

    private function __construct() {}

    /**
     * Parses identity provider metadata, accepting either a single
     * `EntityDescriptor` or an `EntitiesDescriptor` containing exactly one
     * IdP entity (as older Keycloak exports wrap it).
     */
    public static function readIdentityProvider(string $xml): SamlIdentityProvider|SamlFailure
    {
        $document = SamlXml::read(
            xml: $xml,
            longestBytes: self::LONGEST_BYTES,
            elementsAndTextOnly: false,
        );
        if ($document instanceof SamlFailure) {
            return $document;
        }
        /** @var DOMElement $root read() answers only a document that has one. */
        $root = $document->documentElement;
        $entities = match (true) {
            SamlXml::is(element: $root, namespace: SamlNamespace::METADATA, name: 'EntityDescriptor') => [$root],
            SamlXml::is(element: $root, namespace: SamlNamespace::METADATA, name: 'EntitiesDescriptor')
                => SamlXml::childElementsByName(parent: $root)[self::ENTITY_DESCRIPTOR] ?? [],
            default => null,
        };
        if ($entities === null) {
            return SamlFailure::NOT_METADATA;
        }
        $providers = [];
        foreach ($entities as $entity) {
            foreach (SamlXml::childElementsByName(
                parent: $entity,
            )[self::IDENTITY_PROVIDER_DESCRIPTOR] ?? [] as $descriptor) {
                $protocols = preg_split(
                    pattern: '/[ \t\r\n]+/',
                    subject: $descriptor->getAttribute(
                        qualifiedName: 'protocolSupportEnumeration',
                    ),
                    flags: PREG_SPLIT_NO_EMPTY,
                );
                if (
                    $protocols !== false
                    && in_array(
                        needle: self::SAML_2_PROTOCOL,
                        haystack: $protocols,
                        strict: true,
                    )
                ) {
                    $providers[] = [$entity, $descriptor];
                }
            }
        }
        if ($providers === []) {
            return SamlFailure::NO_IDENTITY_PROVIDER;
        }
        if (count(value: $providers) !== 1) {
            return SamlFailure::SEVERAL_IDENTITY_PROVIDERS;
        }
        [$entity, $descriptor] = $providers[0];
        $entityId = $entity->getAttribute(qualifiedName: 'entityID');
        if ($entityId === '') {
            return SamlFailure::NOT_METADATA;
        }
        $parts = SamlXml::childElementsByName(parent: $descriptor);
        // Keep the first endpoint listed for each binding, preserving provider order.
        $signOnUrls = [];
        foreach ($parts[self::SIGN_ON_SERVICE] ?? [] as $service) {
            $location = $service->getAttribute(qualifiedName: 'Location');
            if ($location !== '') {
                $signOnUrls[$service->getAttribute(
                    qualifiedName: 'Binding',
                )] ??= $location;
            }
        }
        $redirectSignOnUrl = $signOnUrls[SamlBinding::REDIRECT->value] ?? null;
        $postSignOnUrl = $signOnUrls[SamlBinding::POST->value] ?? null;
        if ($redirectSignOnUrl === null && $postSignOnUrl === null) {
            return SamlFailure::NO_SIGN_ON_ADDRESS;
        }
        $certificates = self::signingCertificates(
            keyDescriptors: $parts[self::KEY_DESCRIPTOR] ?? [],
        );
        if ($certificates === []) {
            return SamlFailure::NO_SIGNING_CERTIFICATE;
        }
        return new SamlIdentityProvider(
            entityId: $entityId,
            redirectSignOnUrl: $redirectSignOnUrl,
            postSignOnUrl: $postSignOnUrl,
            signingCertificates: $certificates,
            // An XML boolean is written as a word or as a digit.
            wantsRequestsSigned: in_array(
                needle: trim(
                    string: $descriptor->getAttribute(
                        qualifiedName: 'WantAuthnRequestsSigned',
                    ),
                ),
                haystack: ['true', '1'],
                strict: true,
            ),
        );
    }

    /**
     * Generates our service provider metadata XML advertising our entity ID,
     * ACS URLs (first entry marked default), signing certificate, and that we
     * sign AuthnRequests and require signed assertions.
     *
     * @param non-empty-list<string> $assertionConsumerServiceUrls
     */
    public static function serviceProvider(
        string $entityId,
        array $assertionConsumerServiceUrls,
        string $signingCertificateDer,
    ): string {
        $metadata = SamlNamespace::METADATA->value;
        $signature = SamlNamespace::SIGNATURE->value;
        $protocol = self::SAML_2_PROTOCOL;
        $postBinding = SamlBinding::POST->value;
        $entity = SamlXml::escaped(text: $entityId);
        $certificate = base64_encode(string: $signingCertificateDer);
        $answerServices = '';
        foreach ($assertionConsumerServiceUrls as $index => $url) {
            $answerTo = SamlXml::escaped(text: $url);
            $isDefault = $index === 0 ? ' isDefault="true"' : '';
            $answerServices .=
                "<md:AssertionConsumerService Binding=\"{$postBinding}\""
                . " Location=\"{$answerTo}\" index=\"{$index}\"{$isDefault}/>";
        }
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
                . "\n"
                . "<md:EntityDescriptor xmlns:md=\"{$metadata}\" entityID=\"{$entity}\">"
                . '<md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true"'
                . " protocolSupportEnumeration=\"{$protocol}\">"
                . "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{$signature}\">"
                . "<ds:X509Data><ds:X509Certificate>{$certificate}</ds:X509Certificate></ds:X509Data>"
                . '</ds:KeyInfo></md:KeyDescriptor>'
                . $answerServices
                . '</md:SPSSODescriptor></md:EntityDescriptor>'
                . "\n"
        );
    }

    /**
     * Extracts unique valid signing certificates (including descriptors with
     * no `use` attribute) whose keys use a supported algorithm.
     *
     * @param list<DOMElement> $keyDescriptors
     *
     * @return list<X509Certificate>
     */
    private static function signingCertificates(array $keyDescriptors): array
    {
        $byDer = [];
        foreach ($keyDescriptors as $keyDescriptor) {
            $use = $keyDescriptor->getAttribute(qualifiedName: 'use');
            if ($use !== '' && $use !== 'signing') {
                continue;
            }
            foreach (SamlXml::childElementsByName(
                parent: $keyDescriptor,
            )[self::KEY_INFO] ?? [] as $keyInfo) {
                foreach (SamlXml::childElementsByName(
                    parent: $keyInfo,
                )[self::X509_DATA] ?? [] as $x509Data) {
                    foreach (SamlXml::childElementsByName(
                        parent: $x509Data,
                    )[self::X509_CERTIFICATE] ?? [] as $written) {
                        $der = SamlXml::base64(element: $written);
                        $certificate = $der === null
                            ? null
                            : X509Certificate::read(der: $der);
                        // XML Signature does not define an ML-DSA algorithm, so skip ML-DSA keys.
                        $type = $certificate?->publicKey->type;
                        if (
                            $certificate !== null
                            && $type !== null
                            && !$type->isMlDsa()
                        ) {
                            $byDer[$certificate->der] = $certificate;
                        }
                    }
                }
            }
        }
        $certificates = [];
        foreach ($byDer as $certificate) {
            $certificates[] = $certificate;
        }
        return $certificates;
    }
}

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
use const PREG_SPLIT_NO_EMPTY;

/**
 * SAML 2.0 metadata: the document each side gives the other to set a
 * connection up. A provider's says where it takes sign-in requests and
 * which certificates it signs with; ours says who we are, where answers
 * are posted and which certificate signs our requests.
 * A provider's metadata is read for those facts only. Whoever gives it to
 * us is whom we trust for it, so a signature on it is not checked.
 */
final class SamlMetadata
{
    /** The longest metadata taken, in bytes. One provider's is a few thousand; some carry several long certificates. */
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
     * The provider a metadata document describes, or why it does not read
     * as one. The document is one entity's, or a group holding exactly
     * one entity that is a provider, as older Keycloak wraps its own.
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
        // The first address given for each binding, as the provider orders them.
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
            wantsRequestsSigned: $descriptor->getAttribute(
                qualifiedName: 'WantAuthnRequestsSigned',
            ) === 'true',
        );
    }

    /**
     * Our own metadata, for a provider to read: who we are, the
     * addresses its answers may be posted to (the first is the default),
     * the certificate our requests are signed with, and that we sign
     * requests and want what comes back signed.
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
     * The certificates a provider's key descriptors give for signing (a
     * descriptor with no use is for signing too), those that read and
     * hold a key of a supported type; the same one given twice is kept
     * once.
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
                        // XML Signature has no ML-DSA algorithm, so such a key could never sign a response.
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

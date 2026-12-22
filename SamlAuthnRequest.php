<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml;

use DOMDocument;
use DOMElement;
use OpenSSLAsymmetricKey;
use RuntimeException;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanSaml\_enum\SamlBinding;
use ZanHosting\ZanSaml\_enum\SamlNamespace;
use ZanHosting\ZanSaml\_enum\SamlSignatureAlgorithm;
use function base64_encode;
use function bin2hex;
use function gmdate;
use function gzdeflate;
use function random_bytes;
use function rawurlencode;
use function str_contains;

/**
 * Our sign-in request to a provider (a SAML 2.0 AuthnRequest): it asks
 * the provider to sign the person in and post its answer to our address.
 * It travels through the browser, in the address it is sent to (the
 * redirect binding) or in a form it posts (the POST binding), signed
 * either way so the provider can tell it is ours.
 */
final readonly class SamlAuthnRequest
{
    private function __construct(
        /** The request's ID, which the provider's answer must name. */ public string $id,
        /** The request, unsigned. */ public string $xml,
    ) {}

    /**
     * A new request. Its ID is random: the answer must name it, so one
     * that could be guessed would let someone else's answer be passed off
     * as the reply to this sign-in.
     *
     * @param string $signOnUrl The provider's sign-on address this request
     *     is sent to.
     * @param bool $forceAuthn Whether the provider must have the person
     *     sign in afresh (ForceAuthn), not take a session it holds.
     */
    public static function create(
        string $serviceProviderEntityId,
        string $assertionConsumerServiceUrl,
        string $signOnUrl,
        int $issuedAt,
        bool $forceAuthn = false,
    ): self {
        // An XML ID never starts with a digit.
        $id = '_' . bin2hex(string: random_bytes(length: 20));
        $protocol = SamlNamespace::PROTOCOL->value;
        $assertion = SamlNamespace::ASSERTION->value;
        $postBinding = SamlBinding::POST->value;
        $issueInstant = gmdate(format: 'Y-m-d\TH:i:s\Z', timestamp: $issuedAt);
        $destination = SamlXml::escaped(text: $signOnUrl);
        $answerTo = SamlXml::escaped(text: $assertionConsumerServiceUrl);
        $issuer = SamlXml::escaped(text: $serviceProviderEntityId);
        // SAML Core §3.4.1: the identity provider authenticates the person afresh rather than relying on an earlier session.
        $forceAuthnAttribute = $forceAuthn ? ' ForceAuthn="true"' : '';
        return new self(
            id: $id,
            xml: "<samlp:AuthnRequest xmlns:samlp=\"{$protocol}\" xmlns:saml=\"{$assertion}\""
                . " ID=\"{$id}\" Version=\"2.0\" IssueInstant=\"{$issueInstant}\""
                . " Destination=\"{$destination}\" ProtocolBinding=\"{$postBinding}\""
                . " AssertionConsumerServiceURL=\"{$answerTo}\"{$forceAuthnAttribute}>"
                . "<saml:Issuer>{$issuer}</saml:Issuer>"
                . '</samlp:AuthnRequest>',
        );
    }

    /**
     * The address to send the browser to, by the redirect binding: the
     * request deflated into the query, with our signature over the query
     * as SAML's bindings write it (§3.4.4.1).
     *
     * @param string|null $relayState Handed back with the answer, at most
     *     80 bytes.
     */
    public function redirectUrl(
        string $signOnUrl,
        ?string $relayState,
        OpenSSLAsymmetricKey $privateKey,
        X509KeyType $keyType,
    ): string {
        $deflated = gzdeflate(data: $this->xml);
        if ($deflated === false) {
            throw new RuntimeException(
                message: 'The sign-in request could not be deflated.',
            );
        }
        $query =
            'SAMLRequest='
            . rawurlencode(
                string: base64_encode(string: $deflated),
            );
        if ($relayState !== null) {
            $query .= '&RelayState=' . rawurlencode(string: $relayState);
        }
        $query .=
            '&SigAlg='
            . rawurlencode(
                string: SamlSignatureAlgorithm::of(keyType: $keyType)->value,
            );
        // Signed exactly as sent: these three, in this order, already encoded.
        $signature = SamlSignature::signatureOver(
            signed: $query,
            privateKey: $privateKey,
            keyType: $keyType,
        );
        $query .=
            '&Signature='
            . rawurlencode(
                string: base64_encode(string: $signature),
            );
        $joiner = str_contains(haystack: $signOnUrl, needle: '?') ? '&' : '?';
        return $signOnUrl . $joiner . $query;
    }

    /**
     * The `SAMLRequest` field of the form the browser posts to the
     * provider, by the POST binding: the request with our signature
     * inside it, in base64.
     */
    public function signedPostField(
        OpenSSLAsymmetricKey $privateKey,
        X509KeyType $keyType,
        string $certificateDer,
    ): string {
        $document = new DOMDocument();
        $document->loadXML(source: $this->xml);
        $request = $document->documentElement;
        $issuer = $request?->firstChild;
        if (!$request instanceof DOMElement || $issuer === null) {
            throw new RuntimeException(
                message: 'The sign-in request does not read back.',
            );
        }
        SamlSignature::sign(
            element: $request,
            before: $issuer->nextSibling,
            privateKey: $privateKey,
            keyType: $keyType,
            certificateDer: $certificateDer,
        );
        $signed = $document->saveXML(node: $request);
        if ($signed === false) {
            throw new RuntimeException(
                message: 'The signed sign-in request could not be written.',
            );
        }
        return base64_encode(string: $signed);
    }
}

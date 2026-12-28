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
 * Builds a SAML 2.0 AuthnRequest asking an identity provider to sign a user in
 * and post the response back to our ACS URL. Supports both the Redirect binding
 * (deflated query parameter) and the POST binding (enveloped XML signature).
 * Both bindings carry our signature, so the provider can tell the request is ours.
 */
final readonly class SamlAuthnRequest
{
    private function __construct(
        /** Request ID that the provider's response must reference in `InResponseTo`. */ public string $id,
        /**
         * Unsigned AuthnRequest XML.
         *
         * @internal
         */
        public string $xml,
    ) {}

    /**
     * Creates a new AuthnRequest with a random ID so an attacker cannot
     * forge a matching `InResponseTo` response.
     *
     * @param string $signOnUrl Identity provider sign-on endpoint URL.
     * @param bool $forceAuthn Sets `ForceAuthn="true"` so the provider asks
     *     the user to sign in again instead of reusing an existing session.
     */
    public static function create(
        string $serviceProviderEntityId,
        string $assertionConsumerServiceUrl,
        string $signOnUrl,
        int $issuedAt,
        bool $forceAuthn = false,
    ): self {
        // XML IDs cannot start with a digit.
        $id = '_' . bin2hex(string: random_bytes(length: 20));
        $protocol = SamlNamespace::PROTOCOL->value;
        $assertion = SamlNamespace::ASSERTION->value;
        $postBinding = SamlBinding::POST->value;
        $issueInstant = gmdate(format: 'Y-m-d\TH:i:s\Z', timestamp: $issuedAt);
        $destination = SamlXml::escaped(text: $signOnUrl);
        $answerTo = SamlXml::escaped(text: $assertionConsumerServiceUrl);
        $issuer = SamlXml::escaped(text: $serviceProviderEntityId);
        // SAML Core §3.4.1: require the identity provider to re-authenticate instead of reusing an existing session.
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
     * Builds the Redirect-binding URL: deflates the request into the query
     * string and appends the signature as specified in SAML Bindings §3.4.4.1.
     *
     * @param string|null $relayState Opaque state echoed back in the response
     *     (at most 80 bytes).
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
        // Sign the exact encoded query string in order: SAMLRequest, optional RelayState, and SigAlg.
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
     * Builds the base64-encoded `SAMLRequest` form field for the POST binding,
     * with an enveloped XML signature inside the element.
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

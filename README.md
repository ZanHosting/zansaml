# zansaml

`zansaml` is a PHP library implementing a SAML 2.0 Service Provider. Use it in PHP applications that offer enterprise single sign-on with SAML identity providers such as Microsoft Entra ID, Okta, or Keycloak. It parses identity provider metadata, generates service provider metadata, creates signed `AuthnRequest` messages for HTTP-Redirect and HTTP-POST bindings, and strictly verifies incoming SAML responses and XML signatures against the expected identity provider keys.

## Installation

```sh
composer require zanhosting/zansaml
```

Requires PHP 8.5 or newer with the extensions `ctype`, `dom`, `filter`, `hash`, `json`, `libxml`, `mbstring`, `openssl`, `sodium`, and `zlib`.

## Usage

### Reading identity provider metadata

```php
use ZanHosting\ZanSaml\SamlMetadata;
use ZanHosting\ZanSaml\_dto\SamlIdentityProvider;

$idp = SamlMetadata::readIdentityProvider(xml: $metadataXml);
if (!$idp instanceof SamlIdentityProvider) {
    // $idp is a SamlFailure enum case.
    $reason = $idp->refusal();
}
```

### Creating and signing an AuthnRequest

```php
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanSaml\SamlAuthnRequest;

$request = SamlAuthnRequest::create(
    serviceProviderEntityId: 'https://sp.example/saml',
    assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
    signOnUrl: $idp->redirectSignOnUrl,
    issuedAt: time(),
);

$spPrivateKey = openssl_pkey_get_private($spPrivateKeyPem);
if ($spPrivateKey === false) {
    throw new RuntimeException('Invalid service provider private key.');
}

$redirectUrl = $request->redirectUrl(
    signOnUrl: $idp->redirectSignOnUrl,
    relayState: $state,
    privateKey: $spPrivateKey, // OpenSSLAsymmetricKey, not a PEM string
    keyType: X509KeyType::EC_P256,
);
```

### Verifying a posted SAMLResponse

```php
use ZanHosting\ZanSaml\SamlResponse;
use ZanHosting\ZanSaml\_dto\SamlAssertion;
use ZanHosting\ZanSaml\_dto\SamlExpectedResponse;

$expected = new SamlExpectedResponse(
    identityProviderEntityId: $idp->entityId,
    identityProviderKeys: $idp->signingKeys(),
    serviceProviderEntityId: 'https://sp.example/saml',
    assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
    requestId: $request->id,
    now: time(),
);

$assertion = SamlResponse::verify(
    samlResponse: $_POST['SAMLResponse'],
    expected: $expected,
);

if ($assertion instanceof SamlAssertion) {
    $subject = $assertion->nameId;
    $email = $assertion->firstValue(attributeName: 'email');
}
```

## Main components

- `SamlMetadata`: Parses identity provider metadata (`readIdentityProvider()`) into a `SamlIdentityProvider` or `SamlFailure`, and builds service provider metadata XML (`serviceProvider()`).
- `SamlAuthnRequest`: Creates an `AuthnRequest` (`create()`) and signs it for HTTP-Redirect (`redirectUrl()`) or HTTP-POST (`signedPostField()`).
- `SamlResponse`: Verifies a base64-encoded `SAMLResponse` form field (`verify()`) or raw XML (`verifyXml()`) against a `SamlExpectedResponse`, returning either a `SamlAssertion` or a `SamlFailure`.
- `SamlSignature`: Signs and verifies enveloped XML signatures (RSA-SHA256 and ECDSA-SHA256) using exclusive canonicalization.
- `SamlXml`: Strict XML loader and helper utilities that refuse any document with a DTD or doctype, never load external entities, includes, or network resources, and refuse comments, processing instructions, and CDATA in a response (not in metadata).
- `_dto\SamlAssertion`, `_dto\SamlExpectedResponse`, and `_dto\SamlIdentityProvider`: Value objects for assertions, validation expectations, and parsed metadata.
- `_enum\SamlBinding`, `_enum\SamlFailure`, `_enum\SamlNamespace`, and `_enum\SamlSignatureAlgorithm`: Protocol and error enums.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).

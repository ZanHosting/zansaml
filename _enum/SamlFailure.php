<?php

declare(strict_types=1);

namespace ZanHosting\ZanSaml\_enum;

/**
 * Reason a SAML document was rejected (reporting the first failed check).
 * Responses are accepted only in a narrow canonical shape, so most cases
 * represent conditions real providers never send.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum SamlFailure
{
    case NOT_BASE64;
    case TOO_LONG;
    case ENCODING;
    case DOCTYPE;
    case COMMENT;
    case NOT_XML;
    case NOT_A_RESPONSE;
    case PROVIDER_REFUSED;
    case ENCRYPTED;
    case ASSERTION_COUNT;
    case DUPLICATE_ID;
    case NOT_SIGNED;
    case SIGNATURE_PLACEMENT;
    case SIGNATURE_SHAPE;
    case ALGORITHM;
    case REFERENCE;
    case SIGNATURE_INVALID;
    case DIGEST_MISMATCH;
    case ASSERTION_SHAPE;
    case ISSUER;
    case SUBJECT;
    case TIME_FORMAT;
    case NOT_YET_VALID;
    case EXPIRED;
    case AUDIENCE;
    case CONDITION;
    case DESTINATION;
    case IN_RESPONSE_TO;
    case NOT_METADATA;
    case NO_IDENTITY_PROVIDER;
    case SEVERAL_IDENTITY_PROVIDERS;
    case NO_SIGN_ON_ADDRESS;
    case NO_SIGNING_CERTIFICATE;

    /** Returns the refusal clause describing this failure (suitable at the end of a sentence). */
    public function refusal(): string
    {
        return match ($this) {
            self::NOT_BASE64 => 'is not base64.',
            self::TOO_LONG => 'is empty, or longer than a document of its kind may be.',
            self::ENCODING => 'is not UTF-8, or declares another encoding.',
            self::DOCTYPE => 'holds a document type declaration, which could define entities or name outside files.',
            self::COMMENT
                => 'holds a comment, a processing instruction or a CDATA section, none of which a response may hold: they can make the text that is read differ from the text that was signed.',
            self::NOT_XML => 'is not well-formed XML.',
            self::NOT_A_RESPONSE => 'is not a SAML 2.0 response: its root, version or parts are not those of one.',
            self::PROVIDER_REFUSED => 'says the provider did not sign the person in.',
            self::ENCRYPTED => 'holds an encrypted assertion, name or attribute, which is not read.',
            self::ASSERTION_COUNT => 'does not hold exactly one assertion, directly in the response.',
            self::DUPLICATE_ID => 'uses the same ID on more than one element.',
            self::NOT_SIGNED => 'is not signed: neither the response nor its assertion carries a signature.',
            self::SIGNATURE_PLACEMENT
                => 'holds a signature somewhere other than directly in the response or directly in its assertion, or more than one in either.',
            self::SIGNATURE_SHAPE => 'has a signature whose parts are not those of the one shape that is taken.',
            self::ALGORITHM
                => 'is signed with an algorithm other than exclusive canonicalization, a SHA-256 digest, and RSA or ECDSA with SHA-256, or with a transform beyond the enveloped signature and exclusive canonicalization.',
            self::REFERENCE => 'has a signature that does not point, by ID, at the element it sits in.',
            self::SIGNATURE_INVALID => 'has a signature none of the provider\'s keys made.',
            self::DIGEST_MISMATCH => 'was changed after it was signed: its digest is not the signed one.',
            self::ASSERTION_SHAPE
                => 'has an assertion whose parts are not those of a sign-in: one issuer, one subject, its conditions and a statement that the person signed in.',
            self::ISSUER => 'names an issuer other than the provider.',
            self::SUBJECT
                => 'names no person, or confirms them in a way other than as the bearer of an answer to our request at our address.',
            self::TIME_FORMAT => 'holds a time that is not written as SAML writes one: UTC, ending in Z.',
            self::NOT_YET_VALID => 'is not valid yet.',
            self::EXPIRED => 'has expired.',
            self::AUDIENCE => 'is not meant for us: its audience does not name us.',
            self::CONDITION => 'holds a condition that is not known here, which SAML says to refuse.',
            self::DESTINATION => 'was sent to an address other than ours.',
            self::IN_RESPONSE_TO => 'does not answer the request we sent.',
            self::NOT_METADATA => 'is not SAML 2.0 metadata describing one entity.',
            self::NO_IDENTITY_PROVIDER => 'describes no SAML 2.0 identity provider.',
            self::SEVERAL_IDENTITY_PROVIDERS => 'describes more than one SAML 2.0 identity provider.',
            self::NO_SIGN_ON_ADDRESS => 'gives no sign-on address for the redirect or the POST binding.',
            self::NO_SIGNING_CERTIFICATE
                => 'gives no signing certificate that reads, with an RSA key of 2048, 3072 or 4096 bits or a P-256, P-384 or P-521 one.',
        };
    }
}

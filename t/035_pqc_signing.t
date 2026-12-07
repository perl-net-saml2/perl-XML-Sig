use strict;
use warnings;
use Test::More;
use Test::Exception;
use MIME::Base64;
use XML::LibXML;
use Test::Lib;
use Test::XML::Sig;

# ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signatures, using the
# identifiers of draft-eastlake-rfc9231bis-xmlsec-uris.  They need
# Crypt::OpenSSL3 built against OpenSSL 3.5 or later.

plan skip_all => 'Crypt::OpenSSL3 is not installed'
    unless eval { require Crypt::OpenSSL3; 1 };
plan skip_all => 'OpenSSL ' . Crypt::OpenSSL3::version() . ' does not provide ML-DSA'
    unless Crypt::OpenSSL3::Signature->fetch('ML-DSA-65');

my $DSIG   = 'http://www.w3.org/2000/09/xmldsig#';
my $DSIG11 = 'http://www.w3.org/2009/xmldsig11#';
my $MORE26 = 'http://www.w3.org/2026/08/xmldsig-more#';

sub xpc {
    my ($xml) = @_;
    my $xpc = XML::LibXML::XPathContext->new(XML::LibXML->load_xml(string => $xml));
    $xpc->registerNs('dsig', $DSIG);
    $xpc->registerNs('dsig11', $DSIG11);
    $xpc->registerNs('more26', $MORE26);
    return $xpc;
}

my $xml = '<foo ID="_123"><bar>content</bar></foo>';

# Replace the SignatureValue of a signed document
sub with_signature_value {
    my ($signed, $value) = @_;
    $signed =~ s{(<dsig:SignatureValue>).*?(</dsig:SignatureValue>)}{$1$value$2}s
        or die 'no SignatureValue';
    return $signed;
}

sub signature_value {
    my ($signed) = @_;
    $signed =~ m{<dsig:SignatureValue>(.*?)</dsig:SignatureValue>}s
        or die 'no SignatureValue';
    return decode_base64($1);
}

# The base64 SubjectPublicKeyInfo of a certificate's public key
sub spki_of_cert {
    my ($file) = @_;
    my $bio = Crypt::OpenSSL3::BIO->new_mem;
    $bio->write(slurp_file($file));
    my $cert = Crypt::OpenSSL3::X509->read_pem($bio) or die "cannot read $file";
    return encode_base64($cert->get_pubkey->encode_der_public_key, '');
}

sub cert_body {
    my ($file) = @_;
    my $pem = slurp_file($file);
    $pem =~ s/-----[^-]*-----//g;
    $pem =~ s/\s+//g;
    return $pem;
}

foreach my $alg (qw(ml-dsa-44 ml-dsa-65 ml-dsa-87 slh-dsa-sha2-128s)) {
    my $key  = "t/$alg.private.key";
    my $cert = "t/$alg.cert.pem";
    my $uri  = $MORE26 . $alg;

    # x509: the certificate travels in the document
    my $sig = XML::Sig->new({ x509 => 1, key => $key, cert => $cert });
    isa_ok($sig, 'XML::Sig');
    my $signed = $sig->sign($xml);
    ok($signed, "$alg: XML signed with x509");

    my $xpc = xpc($signed);
    is($xpc->findvalue('//dsig:SignedInfo/dsig:SignatureMethod/@Algorithm'),
        $uri, "$alg: SignatureMethod URI");
    ok($xpc->exists('//dsig:KeyInfo/dsig:X509Data/dsig:X509Certificate'),
        "$alg: X509Certificate in KeyInfo");
    ok(!$xpc->exists('//more26:SignatureContext'),
        "$alg: no SignatureContext without a context");

    my $verifier = XML::Sig->new();
    ok($verifier->verify($signed), "$alg: verified with the embedded certificate");
    is(lc($verifier->signer_cert->key_alg_name), $alg,
        "$alg: signer_cert key algorithm");
    is_deeply($verifier->verified_ids, ['_123'], "$alg: verified_ids");

    ok(XML::Sig->new({ cert => $cert })->verify($signed),
        "$alg: verified with a provided certificate");
    ok(!XML::Sig->new({ cert => 't/rsa.cert.pem' })->verify($signed),
        "$alg: not verified with an RSA certificate");

    (my $tampered = $signed) =~ s/content/tampered/;
    ok(!XML::Sig->new()->verify($tampered), "$alg: tampered content fails");

    # No x509: the public key travels as dsig11:DEREncodedKeyValue
    $sig = XML::Sig->new({ key => $key });
    $signed = $sig->sign($xml);
    ok($signed, "$alg: XML signed without x509");
    $xpc = xpc($signed);
    ok($xpc->exists('//dsig:KeyInfo/dsig11:DEREncodedKeyValue'),
        "$alg: DEREncodedKeyValue in KeyInfo");
    ok(XML::Sig->new()->verify($signed), "$alg: verified with DEREncodedKeyValue");
    ($tampered = $signed) =~ s/content/tampered/;
    ok(!XML::Sig->new()->verify($tampered), "$alg: tampered content fails (DEREncodedKeyValue)");

    # The key in the document must match the SignatureMethod
    my $other = $alg eq 'ml-dsa-87' ? 'ml-dsa-44' : 'ml-dsa-87';
    (my $swapped = $signed) =~ s/\Q$uri\E/$MORE26$other/;
    ok(!XML::Sig->new()->verify($swapped), "$alg: SignatureMethod for another parameter set fails");

    # Negative cases: wrong key, altered signature, altered SignedInfo,
    # substituted public key and malformed values.  $signed here carries
    # a DEREncodedKeyValue; $x509_signed carries the certificate.
    my $other_cert = "t/$alg.other.cert.pem";
    my $x509_signed = XML::Sig->new({ x509 => 1, key => $key, cert => $cert })->sign($xml);
    ok(XML::Sig->new({ cert => $cert })->verify($x509_signed),
        "$alg: control - verifies with the signing certificate");
    ok(!XML::Sig->new({ cert => $other_cert })->verify($x509_signed),
        "$alg: not verified with a different $alg certificate");

    my $value = signature_value($signed);
    my $flipped = $value;
    substr($flipped, 0, 1) = chr(ord(substr($flipped, 0, 1)) ^ 0x01);
    ok(!XML::Sig->new()->verify(with_signature_value($signed, encode_base64($flipped, ''))),
        "$alg: one bit flipped in SignatureValue fails");
    my $last = $value;
    substr($last, -1, 1) = chr(ord(substr($last, -1, 1)) ^ 0x80);
    ok(!XML::Sig->new()->verify(with_signature_value($signed, encode_base64($last, ''))),
        "$alg: last byte altered in SignatureValue fails");
    ok(!XML::Sig->new()->verify(with_signature_value($signed,
            encode_base64(substr($value, 0, length($value) - 1), ''))),
        "$alg: truncated SignatureValue fails");
    ok(!XML::Sig->new()->verify(with_signature_value($signed, encode_base64($value . "\0", ''))),
        "$alg: extended SignatureValue fails");
    ok(!XML::Sig->new()->verify(with_signature_value($signed, encode_base64('garbage', ''))),
        "$alg: garbage SignatureValue fails");
    ok(!XML::Sig->new()->verify(with_signature_value($signed, '')),
        "$alg: empty SignatureValue fails");

    # Signature made by the same key over different content
    my $other_doc = XML::Sig->new({ key => $key })->sign('<foo ID="_123"><bar>other</bar></foo>');
    ok(!XML::Sig->new()->verify(with_signature_value($signed,
            encode_base64(signature_value($other_doc), ''))),
        "$alg: SignatureValue from another document fails");

    # Signature made by a different key of the same algorithm over the
    # same content, pasted in with the original key left in place
    my $other_signed = XML::Sig->new({ key => "t/$alg.other.private.key" })->sign($xml);
    ok(!XML::Sig->new()->verify(with_signature_value($signed,
            encode_base64(signature_value($other_signed), ''))),
        "$alg: SignatureValue made with a different key fails");

    # SignedInfo changed while the Reference digest stays valid: only the
    # signature over SignedInfo can catch this
    (my $c14n = $signed) =~ s{(<dsig:CanonicalizationMethod Algorithm=")http://www.w3.org/2001/10/xml-exc-c14n#(")}{$1http://www.w3.org/TR/2001/REC-xml-c14n-20010315$2};
    isnt($c14n, $signed, "$alg: CanonicalizationMethod changed");
    ok(!XML::Sig->new()->verify($c14n), "$alg: changed CanonicalizationMethod fails");
    (my $added_ctx = $signed) =~ s{(<dsig:SignatureMethod Algorithm="[^"]*")\s*/>}{$1><more26:SignatureContext xmlns:more26="$MORE26">eA==</more26:SignatureContext></dsig:SignatureMethod>};
    isnt($added_ctx, $signed, "$alg: SignatureContext added");
    ok(!XML::Sig->new()->verify($added_ctx), "$alg: SignatureContext added after signing fails");

    # Key substitution: another key of the same algorithm replaces the
    # one in the document, signature left as is
    my $other_spki = spki_of_cert($other_cert);
    (my $subst_key = $signed) =~ s{(<dsig11:DEREncodedKeyValue[^>]*>).*?(</dsig11:DEREncodedKeyValue>)}{$1$other_spki$2}s;
    isnt($subst_key, $signed, "$alg: DEREncodedKeyValue substituted");
    ok(!XML::Sig->new()->verify($subst_key), "$alg: substituted DEREncodedKeyValue fails");
    my $other_body = cert_body($other_cert);
    (my $subst_cert = $x509_signed) =~ s{(<dsig:X509Certificate>).*?(</dsig:X509Certificate>)}{$1$other_body$2}s;
    isnt($subst_cert, $x509_signed, "$alg: X509Certificate substituted");
    ok(!XML::Sig->new()->verify($subst_cert), "$alg: substituted X509Certificate fails");
    ok(!XML::Sig->new({ x509 => 1 })->verify($subst_cert), "$alg: substituted X509Certificate fails with x509 option");

    # Malformed public keys
    (my $bad_der = $signed) =~ s{(<dsig11:DEREncodedKeyValue[^>]*>).*?(</dsig11:DEREncodedKeyValue>)}{$1bm90IGRlcg==$2}s;
    ok(!XML::Sig->new()->verify($bad_der), "$alg: DEREncodedKeyValue that is not DER fails");
    (my $empty_der = $signed) =~ s{(<dsig11:DEREncodedKeyValue[^>]*>).*?(</dsig11:DEREncodedKeyValue>)}{$1$2}s;
    ok(!XML::Sig->new()->verify($empty_der), "$alg: empty DEREncodedKeyValue fails");
    (my $rsa_der = $signed) =~ s{(<dsig11:DEREncodedKeyValue[^>]*>).*?(</dsig11:DEREncodedKeyValue>)}{$1 . spki_of_cert('t/rsa.cert.pem') . $2}se;
    ok(!XML::Sig->new()->verify($rsa_der), "$alg: DEREncodedKeyValue holding an RSA key fails");

    # A wrong namespace for the fragment is not an allow-listed URI
    (my $badns = $signed) =~ s/\Q$uri\E/http:\/\/www.w3.org\/2001\/04\/xmldsig-more#$alg/;
    throws_ok { XML::Sig->new()->verify($badns) } qr/unsupported hash algorithm/,
        "$alg: fragment under another namespace is rejected";
}

# Context strings (SignatureContext) with ML-DSA-65
{
    my $key  = 't/ml-dsa-65.private.key';
    my $cert = 't/ml-dsa-65.cert.pem';
    my $context = 'XML::Sig test context';

    my $signed = XML::Sig->new({ key => $key, cert => $cert, x509 => 1,
        signature_context => $context })->sign($xml);
    my $xpc = xpc($signed);
    is($xpc->findvalue('//dsig:SignedInfo/dsig:SignatureMethod/more26:SignatureContext'),
        encode_base64($context, ''), 'SignatureContext carries the base64 context');

    ok(XML::Sig->new()->verify($signed),
        'verified using the SignatureContext from the document');
    ok(XML::Sig->new({ signature_context => $context })->verify($signed),
        'verified with a matching application context');
    ok(!XML::Sig->new({ signature_context => 'another context' })->verify($signed),
        'not verified with a different application context');
    ok(!XML::Sig->new({ signature_context => '' })->verify($signed),
        'not verified when the application context is empty but the document has one');
    ok(XML::Sig->new({ cert => $cert, signature_context => $context })->verify($signed),
        'verified with a provided certificate and a matching context');

    # Remove the SignatureContext from the document: SignedInfo changes
    # so the signature no longer matches, and the context is lost
    (my $removed = $signed) =~ s{<dsigmore26:SignatureContext[^>]*>[^<]*</dsigmore26:SignatureContext>}{};
    ok(!XML::Sig->new()->verify($removed), 'not verified once the SignatureContext is removed');

    # Two SignatureContext elements are invalid even when both match
    my $one = qq{<dsigmore26:SignatureContext xmlns:dsigmore26="$MORE26">}
        . encode_base64($context, '') . qq{</dsigmore26:SignatureContext>};
    (my $duplicated = $signed) =~ s{\Q$one\E}{$one$one};
    isnt($duplicated, $signed, 'SignatureContext duplicated');
    ok(!XML::Sig->new()->verify($duplicated), 'two SignatureContext elements fail');

    # A SignatureContext over 255 octets in the document is invalid
    my $long = qq{<dsigmore26:SignatureContext xmlns:dsigmore26="$MORE26">}
        . encode_base64('x' x 256, '') . qq{</dsigmore26:SignatureContext>};
    (my $oversize = $signed) =~ s{\Q$one\E}{$long};
    isnt($oversize, $signed, 'SignatureContext replaced with 256 octets');
    ok(!XML::Sig->new()->verify($oversize), 'SignatureContext over 255 octets fails');
    ok(!XML::Sig->new({ signature_context => 'x' x 255 })->verify($oversize),
        'and is not rescued by a 255 octet application context');

    # Signed without a context, verified with an application context
    my $plain = XML::Sig->new({ key => $key })->sign($xml);
    ok(XML::Sig->new({ signature_context => '' })->verify($plain),
        'empty application context verifies a signature without one');
    ok(!XML::Sig->new({ signature_context => $context })->verify($plain),
        'non-empty application context fails without a SignatureContext');

    throws_ok { XML::Sig->new({ key => $key, signature_context => 'x' x 256 }) }
        qr/255 octets/, 'a context of more than 255 octets is refused';
    throws_ok { XML::Sig->new({ key => 't/rsa.private.key', signature_context => 'x' }) }
        qr/only supported with ML-DSA and SLH-DSA/, 'a context with an RSA key is refused';

    # A SignatureContext is not permitted with other SignatureMethods
    my $rsa = XML::Sig->new({ key => 't/rsa.private.key' })->sign($xml);
    ok(XML::Sig->new()->verify($rsa), 'RSA signed document verifies');
    (my $rsa_ctx = $rsa) =~ s{(<dsig:SignatureMethod [^>]*?)\s*/>}{$1><more26:SignatureContext xmlns:more26="$MORE26">eA==</more26:SignatureContext></dsig:SignatureMethod>};
    isnt($rsa_ctx, $rsa, 'SignatureContext added to the RSA SignatureMethod');
    ok(!XML::Sig->new()->verify($rsa_ctx), 'SignatureContext with RSA fails verification');

    # DEREncodedKeyValue is not supported with other SignatureMethods
    (my $rsa_der = $rsa) =~ s{<dsig:KeyInfo>.*</dsig:KeyInfo>}{<dsig:KeyInfo><dsig11:DEREncodedKeyValue xmlns:dsig11="$DSIG11">AAAA</dsig11:DEREncodedKeyValue></dsig:KeyInfo>}s;
    throws_ok { XML::Sig->new()->verify($rsa_der) } qr/DEREncodedKeyValue is only supported/,
        'DEREncodedKeyValue with RSA is rejected';

    # An HMAC key cannot verify an ML-DSA signature
    ok(!XML::Sig->new({ hmac_key => 'c2VjcmV0' })->verify($plain),
        'ML-DSA signature is not verified with an HMAC key');
}

# A SAML ArtifactResolve signed by xmlsec1 1.3.14 with ML-DSA-65 and the
# certificate in X509Data, generated with:
#   xmlsec1 --sign --lax-key-search \
#     --privkey-pem t/ml-dsa-65.private.key,t/ml-dsa-65.cert.pem \
#     --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:ArtifactResolve
# This pins interoperability with xmlsec1 without needing it installed.
{
    my $xmlsec1_signed = slurp_file('t/signed/saml_request-xmlsec1-ml-dsa-65-signed.xml');
    like($xmlsec1_signed, qr/\Q${MORE26}ml-dsa-65\E/, 'xmlsec1 fixture uses the ML-DSA-65 SignatureMethod');

    my $verifier = XML::Sig->new();
    ok($verifier->verify($xmlsec1_signed), 'xmlsec1 signed SAML ArtifactResolve verified with the embedded certificate');
    is($verifier->signer_cert->key_alg_name, 'ML-DSA-65', 'signer_cert is the ML-DSA-65 certificate');
    is_deeply($verifier->verified_ids, ['_cce4ee769ed970b501d680f697989d14'], 'verified_ids holds the ArtifactResolve ID');
    ok(XML::Sig->new({ cert => 't/ml-dsa-65.cert.pem' })->verify($xmlsec1_signed),
        'xmlsec1 signed SAML ArtifactResolve verified with the certificate file');
    ok(!XML::Sig->new({ cert => 't/ml-dsa-65.other.cert.pem' })->verify($xmlsec1_signed),
        'xmlsec1 signed SAML ArtifactResolve not verified with another ML-DSA-65 certificate');

    (my $tampered = $xmlsec1_signed) =~ s/zxidhlo/tampered/;
    isnt($tampered, $xmlsec1_signed, 'ArtifactResolve content changed');
    ok(!XML::Sig->new()->verify($tampered), 'tampered xmlsec1 signed SAML ArtifactResolve fails');

    (my $flipped = $xmlsec1_signed) =~ s{(<dsig:SignatureValue>)(.*?)(</dsig:SignatureValue>)}{
        my $raw = decode_base64($2);
        substr($raw, 0, 1) = chr(ord(substr($raw, 0, 1)) ^ 0x01);
        $1 . encode_base64($raw, '') . $3;
    }se;
    isnt($flipped, $xmlsec1_signed, 'SignatureValue changed');
    ok(!XML::Sig->new()->verify($flipped), 'xmlsec1 signed SAML ArtifactResolve with a flipped signature bit fails');
}

# sig_hash is ignored for these keys
{
    my $signed = XML::Sig->new({ key => 't/ml-dsa-44.private.key', sig_hash => 'sha512' })->sign($xml);
    like($signed, qr/\Q${MORE26}ml-dsa-44\E/, 'sig_hash does not change the ML-DSA SignatureMethod');
    ok(XML::Sig->new()->verify($signed), 'and the document verifies');
}

done_testing;

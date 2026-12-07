use strict;
use warnings;
use Test::More;
use MIME::Base64;
use XML::LibXML;
use Test::Lib;
use Test::XML::Sig;

# Interoperability of ML-DSA and SLH-DSA signatures between XML::Sig and
# xmlsec1: each signs, the other verifies.  Needs Crypt::OpenSSL3 with
# OpenSSL 3.5 or later and xmlsec1 1.3.10 or later with ML-DSA support.

plan skip_all => 'Crypt::OpenSSL3 is not installed'
    unless eval { require Crypt::OpenSSL3; 1 };
plan skip_all => 'OpenSSL ' . Crypt::OpenSSL3::version() . ' does not provide ML-DSA'
    unless Crypt::OpenSSL3::Signature->fetch('ML-DSA-65');

my $xmlsec = get_xmlsec_features;
plan skip_all => 'xmlsec1 is not installed' unless $xmlsec->{installed};
plan skip_all => "xmlsec1 $xmlsec->{version} does not support ML-DSA" unless $xmlsec->{ml_dsa};

my $DSIG   = 'http://www.w3.org/2000/09/xmldsig#';
my $DSIG11 = 'http://www.w3.org/2009/xmldsig11#';
my $MORE26 = 'http://www.w3.org/2026/08/xmldsig-more#';

my $xml = '<foo ID="_123"><bar>content</bar></foo>';

# A Signature template for xmlsec1 to fill in, with the given
# SignatureMethod fragment, KeyInfo content and optional context string
sub template {
    my ($alg, $keyinfo, $context) = @_;

    my $method = qq{<SignatureMethod Algorithm="$MORE26$alg"/>};
    if (defined $context) {
        my $b64 = encode_base64($context, '');
        $method = qq{<SignatureMethod Algorithm="$MORE26$alg">}
            . qq{<SignatureContext xmlns="$MORE26">$b64</SignatureContext>}
            . qq{</SignatureMethod>};
    }

    return qq{<foo ID="_123"><bar>content</bar>}
        . qq{<Signature xmlns="$DSIG"><SignedInfo>}
        . qq{<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>}
        . $method
        . qq{<Reference URI="#_123"><Transforms>}
        . qq{<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>}
        . qq{<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>}
        . qq{</Transforms>}
        . qq{<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>}
        . qq{<DigestValue/></Reference></SignedInfo><SignatureValue/>}
        . qq{<KeyInfo>$keyinfo</KeyInfo></Signature></foo>};
}

# xmlsec1 does not fill in an empty DEREncodedKeyValue when signing, so
# the template carries the base64 SubjectPublicKeyInfo from the PEM file
sub der_encoded_key_value {
    my ($public_pem) = @_;

    my $spki = slurp_file($public_pem);
    $spki =~ s/-----[^-]*-----//g;
    $spki =~ s/\s+//g;
    return qq{<DEREncodedKeyValue xmlns="$DSIG11">$spki</DEREncodedKeyValue>};
}

# The base64 SubjectPublicKeyInfo of a certificate's public key
sub der_encoded_key_value_body {
    my ($cert_pem) = @_;

    my $bio = Crypt::OpenSSL3::BIO->new_mem;
    $bio->write(slurp_file($cert_pem));
    my $cert = Crypt::OpenSSL3::X509->read_pem($bio) or die "cannot read $cert_pem";
    return encode_base64($cert->get_pubkey->encode_der_public_key, '');
}

# Flip one bit of the SignatureValue, whatever prefix the element uses
sub flip_signature_value {
    my ($signed) = @_;

    $signed =~ s{(<(?:dsig:)?SignatureValue>)(.*?)(</(?:dsig:)?SignatureValue>)}{
        my ($open, $b64, $close) = ($1, $2, $3);
        my $raw = decode_base64($b64);
        substr($raw, 0, 1) = chr(ord(substr($raw, 0, 1)) ^ 0x01);
        $open . encode_base64($raw, '') . $close;
    }se or die 'no SignatureValue';
    return $signed;
}

foreach my $alg (qw(ml-dsa-44 ml-dsa-65 ml-dsa-87 slh-dsa-sha2-128s)) {
    SKIP: {
        skip "xmlsec1 $xmlsec->{version} does not support SLH-DSA", 23
            if $alg =~ /^slh-dsa/ && !$xmlsec->{slh_dsa};

        my $key    = "t/$alg.private.key";
        my $cert   = "t/$alg.cert.pem";
        my $public = "t/$alg.public.pem";

        # XML::Sig signs, xmlsec1 verifies: certificate in X509Data
        my $signed = XML::Sig->new({ x509 => 1, key => $key, cert => $cert })->sign($xml);

        ok($signed, "$alg: signed by XML::Sig with X509Data");
        test_xmlsec1_ok("$alg: XML::Sig X509Data signature verified by xmlsec1",
            $signed, qw(--verify --trusted-pem), $cert, qw(--id-attr:ID foo));

        (my $tampered = $signed) =~ s/content/tampered/;
        ok(!xmlsec1_verify($tampered, qw(--verify --trusted-pem), $cert, qw(--id-attr:ID foo)),
            "$alg: tampered XML::Sig signature rejected by xmlsec1");

        my $other_cert = "t/$alg.other.cert.pem";
        ok(!xmlsec1_verify($signed, qw(--verify --trusted-pem), $other_cert, qw(--id-attr:ID foo)),
            "$alg: XML::Sig signature rejected by xmlsec1 with a different $alg certificate");
        my $flipped = flip_signature_value($signed);
        ok(!xmlsec1_verify($flipped, qw(--verify --trusted-pem), $cert, qw(--id-attr:ID foo)),
            "$alg: XML::Sig signature with a flipped bit rejected by xmlsec1");

        # XML::Sig signs, xmlsec1 verifies: public key in DEREncodedKeyValue
        $signed = XML::Sig->new({ key => $key })->sign($xml);
        ok($signed, "$alg: signed by XML::Sig with DEREncodedKeyValue");
        test_xmlsec1_ok("$alg: XML::Sig DEREncodedKeyValue verified by xmlsec1 using the key in the document",
            $signed, qw(--verify --enabled-key-data der-encoded-key-value --id-attr:ID foo));
        test_xmlsec1_ok("$alg: XML::Sig DEREncodedKeyValue verified by xmlsec1 using the public key file",
            $signed, qw(--verify --lax-key-search --pubkey-pem), $public, qw(--id-attr:ID foo));

        # Key substitution in DEREncodedKeyValue is rejected by xmlsec1
        my $other_spki = der_encoded_key_value_body($other_cert);
        (my $subst = $signed) =~ s{(<dsig11:DEREncodedKeyValue[^>]*>).*?(</dsig11:DEREncodedKeyValue>)}{$1$other_spki$2}s;
        isnt($subst, $signed, "$alg: DEREncodedKeyValue substituted");
        ok(!xmlsec1_verify($subst, qw(--verify --enabled-key-data der-encoded-key-value --id-attr:ID foo)),
            "$alg: substituted DEREncodedKeyValue rejected by xmlsec1");

        # xmlsec1 signs, XML::Sig verifies: certificate in X509Data
        $signed = xmlsec1_sign(template($alg, '<X509Data/>'),
            qw(--lax-key-search --privkey-pem), "$key,$cert", qw(--id-attr:ID foo));
        ok($signed, "$alg: signed by xmlsec1 with X509Data");
        like($signed, qr/<X509Certificate>/, "$alg: xmlsec1 embedded the certificate");

        my $verifier = XML::Sig->new();
        ok($verifier->verify($signed), "$alg: xmlsec1 X509Data signature verified by XML::Sig");
        is(lc($verifier->signer_cert->key_alg_name), $alg, "$alg: signer_cert is the $alg certificate");
        is_deeply($verifier->verified_ids, ['_123'], "$alg: verified_ids");
        ok(XML::Sig->new({ cert => $cert })->verify($signed),
            "$alg: xmlsec1 signature verified by XML::Sig with a provided certificate");
        ($tampered = $signed) =~ s/content/tampered/;
        ok(!XML::Sig->new()->verify($tampered), "$alg: tampered xmlsec1 signature rejected by XML::Sig");
        ok(!XML::Sig->new({ cert => $other_cert })->verify($signed),
            "$alg: xmlsec1 signature rejected by XML::Sig with a different $alg certificate");
        ok(!XML::Sig->new()->verify(flip_signature_value($signed)),
            "$alg: xmlsec1 signature with a flipped bit rejected by XML::Sig");

        # xmlsec1 signs with the other key but the template names this
        # certificate: the certificate does not match the signature
        my $mismatch = xmlsec1_sign(template($alg, '<X509Data/>'),
            qw(--lax-key-search --privkey-pem), "t/$alg.other.private.key,$cert", qw(--id-attr:ID foo));
        ok($mismatch, "$alg: xmlsec1 signed with the other key and this certificate");
        ok(!XML::Sig->new()->verify($mismatch),
            "$alg: certificate that does not match the signing key is rejected by XML::Sig");

        # xmlsec1 signs, XML::Sig verifies: public key in DEREncodedKeyValue
        $signed = xmlsec1_sign(template($alg, der_encoded_key_value($public)),
            qw(--lax-key-search --privkey-pem), $key, qw(--id-attr:ID foo));
        ok($signed, "$alg: signed by xmlsec1 with DEREncodedKeyValue");
        ok(XML::Sig->new()->verify($signed), "$alg: xmlsec1 DEREncodedKeyValue signature verified by XML::Sig");
    }
}

# SignatureContext with ML-DSA-65
{
    my $key     = 't/ml-dsa-65.private.key';
    my $cert    = 't/ml-dsa-65.cert.pem';
    my $context = 'XML::Sig interop context';

    # XML::Sig signs with a context, xmlsec1 verifies
    my $signed = XML::Sig->new({ x509 => 1, key => $key, cert => $cert,
        signature_context => $context })->sign($xml);
    like($signed, qr/SignatureContext/, 'XML::Sig wrote a SignatureContext');
    test_xmlsec1_ok('XML::Sig signature with SignatureContext verified by xmlsec1',
        $signed, qw(--verify --trusted-pem), $cert, qw(--id-attr:ID foo));

    # Without the SignatureContext xmlsec1 verifies with the empty context,
    # which does not match the signature
    (my $stripped = $signed) =~ s{<dsigmore26:SignatureContext[^>]*>[^<]*</dsigmore26:SignatureContext>}{};
    isnt($stripped, $signed, 'SignatureContext removed');
    ok(!xmlsec1_verify($stripped, qw(--verify --trusted-pem), $cert, qw(--id-attr:ID foo)),
        'xmlsec1 rejects the signature once the SignatureContext is removed');

    # xmlsec1 signs with a context, XML::Sig verifies
    $signed = xmlsec1_sign(template('ml-dsa-65', '<X509Data/>', $context),
        qw(--lax-key-search --privkey-pem), "$key,$cert", qw(--id-attr:ID foo));
    ok($signed, 'signed by xmlsec1 with a SignatureContext');
    like($signed, qr/<SignatureContext[^>]*>@{[ encode_base64($context, '') ]}</,
        'xmlsec1 kept the SignatureContext');
    ok(XML::Sig->new()->verify($signed),
        'xmlsec1 signature with SignatureContext verified by XML::Sig using the document context');
    ok(XML::Sig->new({ signature_context => $context })->verify($signed),
        'and with a matching application context');
    ok(!XML::Sig->new({ signature_context => 'another context' })->verify($signed),
        'but not with a different application context');
}

# A SAML document signed by XML::Sig with ML-DSA-65, verified by xmlsec1
{
    my $saml = slurp_file('t/unsigned/saml_request.xml');
    my $signed = XML::Sig->new({ x509 => 1, key => 't/ml-dsa-65.private.key',
        cert => 't/ml-dsa-65.cert.pem' })->sign($saml);
    ok($signed, 'SAML ArtifactResolve signed by XML::Sig with ML-DSA-65');
    ok(XML::Sig->new()->verify($signed), 'and verified by XML::Sig');
    test_xmlsec1_ok('SAML ArtifactResolve ML-DSA-65 signature verified by xmlsec1',
        $signed, qw(--verify --trusted-pem t/ml-dsa-65.cert.pem),
        '--id-attr:ID', 'urn:oasis:names:tc:SAML:2.0:protocol:ArtifactResolve');
}

done_testing;

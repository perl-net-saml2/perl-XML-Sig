use strict;
use warnings;

package XML::Sig;
# VERSION

use Encode qw(encode_utf8);
use Try::Tiny;
# ABSTRACT: XML::Sig - A toolkit to help sign and verify XML Digital Signatures
=head1 NAME

XML::Sig - A toolkit to help sign and verify XML Digital Signatures.

=head1 SYNOPSIS

   my $xml = '<foo ID="abc">123</foo>';
   my $signer = XML::Sig->new({
     key => 'path/to/private.key',
   });

   # create a signature
   my $signed = $signer->sign($xml);
   print "Signed XML: $signed\n";

   # verify a signature
   $signer->verify($signed)
     or die "Signature Invalid.";
   print "Signature valid.\n";

=head1 DESCRIPTION

This perl module provides two primary capabilities: given an XML string, create
and insert digital signatures, or if one is already present in the string verify
it -- all in accordance with the W3C standard governing XML signatures.

=cut

# use 'our' on v5.6.0
use vars qw($VERSION @EXPORT_OK %EXPORT_TAGS $DEBUG);

$DEBUG = 0;

use base qw(Class::Accessor);
XML::Sig->mk_accessors(qw(key));

=head1 PREREQUISITES

=over

=item * L<Digest::SHA>

=item * L<XML::LibXML>

=item * L<MIME::Base64>

=item * L<Crypt::OpenSSL::X509>

=item * L<Crypt::OpenSSL::Bignum>

=item * L<Crypt::PK::RSA>

=item * L<Crypt::OpenSSL::DSA> (>= 0.20 Optional - required for DSA signatures)

=item * L<Crypt::PK::ECC>

=item * L<Crypt::OpenSSL3> (>= 0.013 Optional - required for ML-DSA and SLH-DSA
signatures, and needs OpenSSL 3.5 or later)

=back

=cut

# Nothing is imported: the functions are looked up below, so that a hash the
# installed version does not provide is unsupported rather than fatal.
use Digest::SHA ();
use Crypt::Digest::RIPEMD160 ();
use XML::LibXML;
use MIME::Base64;
use Carp;

# The only hash algorithms XML::Sig will use.  Algorithm names read from a
# document being verified are untrusted and must only ever be looked up
# here - never resolved to a function by name (e.g. with ->can()).
#
# The names below are constants, so ->can() is safe here: it is only used
# to leave out a hash that the installed module version does not provide.
sub _available_functions {
    my ($class, $prefix, @names) = @_;

    my %function;
    foreach my $name (@names) {
        my $ref = $class->can($prefix . $name);
        $function{$name} = $ref if $ref && defined &$ref;
    }
    return %function;
}

my %HASH_FUNCTION = (
    _available_functions('Digest::SHA', '', qw(sha1 sha224 sha256 sha384 sha512)),
    _available_functions('Crypt::Digest::RIPEMD160', '', qw(ripemd160)),
);

my %HMAC_FUNCTION = (
    _available_functions('Digest::SHA', 'hmac_', qw(sha1 sha224 sha256 sha384 sha512)),
);

# Post-quantum signature algorithms: ML-DSA (FIPS 204) and SLH-DSA
# (FIPS 205).  The SignatureMethod identifiers come from
# draft-eastlake-rfc9231bis-xmlsec-uris and are EXPERIMENTAL until that
# draft is published as an RFC.  The key is the XML::Sig key type, which
# is also the fragment of the SignatureMethod URI; the value is the name
# OpenSSL uses for the algorithm.  These are signed and verified with
# Crypt::OpenSSL3, which is loaded only when one of them is used.
use constant NS_DSIG11       => 'http://www.w3.org/2009/xmldsig11#';
use constant NS_DSIG_MORE_26 => 'http://www.w3.org/2026/08/xmldsig-more#';

my %PQ_ALGORITHM = (
    'ml-dsa-44'          => 'ML-DSA-44',
    'ml-dsa-65'          => 'ML-DSA-65',
    'ml-dsa-87'          => 'ML-DSA-87',
    'slh-dsa-sha2-128s'  => 'SLH-DSA-SHA2-128s',
    'slh-dsa-sha2-128f'  => 'SLH-DSA-SHA2-128f',
    'slh-dsa-sha2-192s'  => 'SLH-DSA-SHA2-192s',
    'slh-dsa-sha2-192f'  => 'SLH-DSA-SHA2-192f',
    'slh-dsa-sha2-256s'  => 'SLH-DSA-SHA2-256s',
    'slh-dsa-sha2-256f'  => 'SLH-DSA-SHA2-256f',
    'slh-dsa-shake-128s' => 'SLH-DSA-SHAKE-128s',
    'slh-dsa-shake-128f' => 'SLH-DSA-SHAKE-128f',
    'slh-dsa-shake-192s' => 'SLH-DSA-SHAKE-192s',
    'slh-dsa-shake-192f' => 'SLH-DSA-SHAKE-192f',
    'slh-dsa-shake-256s' => 'SLH-DSA-SHAKE-256s',
    'slh-dsa-shake-256f' => 'SLH-DSA-SHAKE-256f',
);

# Full SignatureMethod URI to key type.  The URI read from a document being
# verified is untrusted and must only ever be looked up here.
my %PQ_SIGNATURE_METHOD = map { (NS_DSIG_MORE_26 . $_) => $_ } keys %PQ_ALGORITHM;

##
## _hash_function($name)
##
## Arguments:
##    $name:    string hash algorithm name (sha1, sha256, ...)
##
## Returns: code reference for the hash function
##
## Dies unless $name is one of the supported hash algorithms
##
sub _hash_function {
    my ($name) = @_;

    if (defined $name && exists $HASH_FUNCTION{$name}) {
        return $HASH_FUNCTION{$name};
    }
    die("XML::Sig - unsupported hash algorithm\n");
}

=head1 USAGE

=head2 SUPPORTED ALGORITHMS & TRANSFORMS

This module supports the following signature methods:

=over

=item * DSA

=item * RSA

=item * RSA encoded as x509

=item * ECDSA

=item * ECDSA encoded as x509

=item * HMAC

=item * ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), optionally encoded as x509

=item * SLH-DSA, all twelve SHA2 and SHAKE parameter sets (FIPS 205),
optionally encoded as x509

=back

ML-DSA and SLH-DSA support is B<EXPERIMENTAL>.  The SignatureMethod
identifiers (C<http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65> and so on)
and the C<SignatureContext> element are taken from the Internet-Draft
I<draft-eastlake-rfc9231bis-xmlsec-uris>, which has not yet been published
as an RFC and could still change.  They require L<Crypt::OpenSSL3> built
against OpenSSL 3.5 or later.  A public key that is not carried in an X509
certificate is encoded as a C<dsig11:DEREncodedKeyValue> element
(XML Signature 1.1).  Note that these signatures are large: an ML-DSA-65
SignatureValue is around 4.4 KB of base64 and SLH-DSA ranges from 7.8 KB
to 49 KB.

This module supports the following canonicalization methods and transforms:

=over

=item * Enveloped Signature

=item * REC-xml-c14n-20010315#

=item * REC-xml-c14n-20010315#WithComments

=item * REC-xml-c14n11-20080502

=item * REC-xml-c14n11-20080502#WithComments

=item * xml-exc-c14n#

=item * xml-exc-c14n#WithComments

=back

=cut

use constant TRANSFORM_ENV_SIG           => 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
use constant TRANSFORM_C14N              => 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
use constant TRANSFORM_C14N_COMMENTS     => 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments';
use constant TRANSFORM_C14N_V1_1         => 'http://www.w3.org/TR/2008/REC-xml-c14n11-20080502';
use constant TRANSFORM_C14N_V1_1_COMMENTS => 'http://www.w3.org/TR/2008/REC-xml-c14n11-20080502#WithComments';
use constant TRANSFORM_EXC_C14N          => 'http://www.w3.org/2001/10/xml-exc-c14n#';
use constant TRANSFORM_EXC_C14N_COMMENTS => 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments';

# Character class for NCNameStartChar (XML 1.0 Fifth Edition):
#   A-Z_a-z          ASCII letters and underscore
#   \xC0-\xD6        Latin-1 supplement: À to Ö
#   \xD8-\xF6        Latin-1 supplement: Ø to ö
#   \xF8-\x{2FF}     Latin Extended A/B, IPA, spacing modifiers
#   \x{370}-\x{37D}  Greek and Coptic
#   \x{37F}-\x{1FFF} Greek through Greek Extended
#   \x{2070}-\x{218F} Superscripts, currency, letterlike symbols
#   \x{2C00}-\x{2FEF} Glagolitic, Coptic, Georgian, Tifinagh
#   \x{3001}-\x{D7FF} CJK punctuation through Hangul syllables
#   \x{F900}-\x{FDCF} CJK compatibility, Arabic presentation A
#   \x{FDF0}-\x{FFFD} Arabic presentation B, halfwidth/fullwidth
#

my $NCNameStartChar = qr{
    [A-Z_a-z
     \xC0-\xD6
     \xD8-\xF6
     \xF8-\x{2FF}
     \x{370}-\x{37D}
     \x{37F}-\x{1FFF}
     \x{2070}-\x{218F}
     \x{2C00}-\x{2FEF}
     \x{3001}-\x{D7FF}
     \x{F900}-\x{FDCF}
     \x{FDF0}-\x{FFFD}]
}x;

# Extras (NameChar-only):
#   -                  hyphen
#   .                  period
#   0-9                ASCII digits
#   \xB7               middle dot (·)
#   \x{0300}-\x{036F}  combining diacritical marks
#   \x{203F}-\x{2040}  undertie (‿) and character tie (⁀)
#
my $NCNameChar = qr{
    (?: $NCNameStartChar
      | [-.0-9\xB7
         \x{0300}-\x{036F}
         \x{203F}-\x{2040}]
    )
}x;

my $NCName = qr{\A ${NCNameStartChar} ${NCNameChar}* \z}x;

sub DESTROY { }

$| = 1;  # autoflush



=head2 OPTIONS

Each of the following options are also accessors on the main
XML::Sig object. TODO Not strictly correct rewrite

=over

=item B<key>

The path to a file containing the contents of a private key. This option
is used only when generating signatures.

=item B<cert>

The path to a file containing a PEM-formatted X509 certificate. This
option is used only when generating signatures with the "x509"
option. This certificate will be embedded in the signed document, and
should match the private key used for the signature.

=item B<cert_text>

A string containing a PEM-formatted X509 certificate. This
option is used only when generating signatures with the "x509"
option. This certificate will be embedded in the signed document, and
should match the private key used for the signature.

=item B<x509>

Takes a true (1) or false (0) value and indicates how you want the
signature to be encoded. When true, the X509 certificate supplied will
be encoded in the signature. Otherwise the native encoding format for
RSA, DSA and ECDSA will be used.

=item B<sig_hash>

Passing sig_hash to new allows you to specify the SignatureMethod
hashing algorithm used when signing the SignedInfo.  RSA and ECDSA
supports the hashes specified sha1, sha224, sha256, sha384 and sha512.
It is ignored for ML-DSA and SLH-DSA keys, which have no separate hash.

DSA supports only sha1 and sha256 (but you really should not sign
anything with DSA anyway).  This is over-ridden by the key's signature
size which is related to the key size.  1024-bit keys require sha1,
2048-bit and 3072-bit keys require sha256.

=item B<digest_hash>

Passing digest_hash to new allows you to specify the DigestMethod
hashing algorithm used when calculating the hash of the XML being
signed.  Supported hashes can be specified sha1, sha224, sha256,
sha384, sha512, ripemd160

=item B<hmac_key>

Base64 encoded hmac_key

=item B<key_name>

The name of the key that should be referenced.  In the case of
xmlsec the --keys-file (ex. t/xmlsec-keys.xml) holds keys with a
KeyName that is referenced by this name.

=item B<no_xml_declaration>

Some applications such as Net::SAML2 expect to sign a fragment of the
full XML document so is this is true (1) it will not include the
XML Declaration at the beginning of the signed XML.  False (0) or
undefined returns an XML document starting with the XML Declaration.

=item B<signature_context>

B<EXPERIMENTAL>.  The context string for ML-DSA and SLH-DSA signatures: a
string of at most 255 octets used for domain separation.  When signing,
a non-empty context is used to create the signature and is also placed,
base64 encoded, in a C<SignatureContext> child of C<SignatureMethod> so
that the signature is self-describing.  When verifying, a context given
here is always the one used: the signature is invalid if the document
carries a different C<SignatureContext>, or none when this context is
non-empty.  When no context is given here the verifier uses the one in
the document, or the empty string if there is none.  A document that
carries a C<SignatureContext> with any other SignatureMethod fails to
verify.

=back

The following options act similar to C<< xmlsec --id-attr:ID
<node-namespace-uri>:<name> >>

=over

=item B<ns>

A HashRef to namespaces you want to define to select the correct attribute ID on

=item B<id_attr>

The xpath string you want to sign your XML message on.

=back

=head2 METHODS

=head3 B<new(...)>

Constructor; see OPTIONS above.

=cut

sub new {
    my $class = shift;
    my $params = shift;
    my $self = {};
    foreach my $prop ( qw/ key cert cert_text ns id_attr/ ) {
        if ( exists $params->{ $prop } ) {
            $self->{ $prop } = $params->{ $prop };
        }
#        else {
#            confess "You need to provide the $prop parameter!";
#        }
    }
    bless $self, $class;
    $self->{ 'x509' } = exists $params->{ x509 } ? 1 : 0;
    if ( exists $params->{ key_name } ) {
        $self->{ key_name } = $params->{ key_name };
    }
    if ( exists $params->{ 'key' } ) {
        $self->_load_key( $params->{ 'key' } );
    }
    if ( exists $params->{ 'cert' } ) {
        $self->_load_cert_file( $params->{ 'cert' } );
    }
    if ( exists $params->{ 'cert_text' } ) {
        $self->_load_cert_text( $params->{ 'cert_text' } );
    }
    if ( exists $params->{ 'hmac_key' } ) {
        $self->_load_hmac_key_info;
    }

    if ( exists $params->{ signature_context } ) {
        my $context = $params->{ signature_context };
        $context = encode_utf8( $context ) if utf8::is_utf8( $context );
        confess "signature_context must not exceed 255 octets"
            if length( $context ) > 255;
        confess "signature_context is only supported with ML-DSA and SLH-DSA keys"
            if defined $self->{ key_type } && !exists $PQ_ALGORITHM{ $self->{ key_type } };
        $self->{ signature_context } = $context;
    }

    if ( exists $params->{ sig_hash } && grep { $_ eq $params->{ sig_hash } } ('sha224', 'sha256', 'sha384', 'sha512', 'ripemd160'))
    {
        $self->{ sig_hash } = $params->{ sig_hash };
    }
    else {
        $self->{ sig_hash } = 'sha256';
    }

    if ( exists $params->{ digest_hash } && grep { $_ eq $params->{ digest_hash } } ('sha1', 'sha224', 'sha256', 'sha384','sha512', 'ripemd160'))
    {
        $self->{ digest_hash } = $params->{ digest_hash };
    }
    else {
        $self->{ digest_hash } = 'sha256';
    }

    if (defined $self->{ key_type } && XML::Sig::check_dsa_version() && $self->{ key_type } eq 'dsa') {
        my $sig_size = $self->{ key_obj }->get_sig_size();

        # The key size dictates the sig size
        if ( $sig_size eq 48 ) {    # 1024-bit key
            $self->{ sig_hash } = 'sha1';
        } else {                    # 2048-bit or 3072-bit key
            $self->{ sig_hash } = 'sha256';
        }
    }

    if ( exists $params->{ no_xml_declaration } && $params->{ no_xml_declaration } == 1 ) {
        $self->{ no_xml_declaration } = 1;
    } else {
        $self->{ no_xml_declaration } = 0;
    }

    if ( !defined $self->{ key_type } && exists $params->{ hmac_key } ) {
        $self->{ hmac_key } = $params->{ hmac_key };
        $self->{ key_type } = 'hmac';
    }

    return $self;
}

=head3 B<sign($xml)>

When given a string of XML, it will return the same string with a signature
generated from the key provided when the XML::Sig object was initialized.

This method will sign all elements in your XML with an ID (case sensitive)
attribute. Each element with an ID attribute will be the basis for a seperate
signature. It will correspond to the URI attribute in the Reference element
that will be contained by the signature. If no ID attribute can be found on
an element, the signature will not be created.

The elements are signed in reverse order currently assuming (possibly
incorrectly) that the lower element in the tree may need to be signed
inclusive of its Signature because it is a child of the higher element.

Arguments:
    $xml:     string XML string

Returns: string  Signed XML

=cut

sub sign {
    my $self = shift;
    my ($xml) = @_;

    die "You cannot sign XML without a private key." unless $self->key || $self->{ hmac_key };

    local $XML::LibXML::skipXMLDeclaration = $self->{ no_xml_declaration };

    my $dom = $self->_load_xml($xml);

    $self->{ parser } = XML::LibXML::XPathContext->new($dom);
    my $parser = $self->{ parser };
    $parser->registerNs('dsig', 'http://www.w3.org/2000/09/xmldsig#');
    $parser->registerNs('ec', 'http://www.w3.org/2001/10/xml-exc-c14n#');
    $parser->registerNs('saml', 'urn:oasis:names:tc:SAML:2.0:assertion');
    if ($self->{ns}) {
        foreach (keys %{$self->{ns}}) {
            $parser->registerNs($_, $self->{ns}{$_});
        }
    }

    print ("Signing XML\n") if $DEBUG;

    my @ids_to_sign = $self->_get_ids_to_sign();

    foreach my $signid (@ids_to_sign) {

        print ("Signing ID $signid\n") if $DEBUG;

        # Temporarily create the Signature XML from the part
        # TODO: ths section needs a rewrite to create the xml in
        # a better way.

        # Create a Reference xml fragment including digest section
        my $digest_xml    = $self->_reference_xml( $signid, "REPLACE DIGEST " . $signid );

        # Create a SignedInfo xml fragment including digest section
        my $signed_info   = $self->_signedinfo_xml( $digest_xml );

        # Create a Signature xml fragment including SignedInfo section
        my $signature_xml = $self->_signature_xml( $signed_info, 'REPLACE SIGNATURE ' . $signid );

        print ("Sign ID: $signid\n") if $DEBUG;

        # Get the XML note to sign base on the ID
        my $xml = $self->_get_xml_to_sign($signid);

        # Canonicalize the XML to http://www.w3.org/2001/10/xml-exc-c14n#
        # TODO Change the Canonicalization method in the xml fragment from _signedinfo_xml
        #    <dsig:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
        #    <dsig:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        my $xml_canon        = $xml->toStringEC14N();

        $self->{digest_method} = _hash_function($self->{ digest_hash });

        # Calculate the digest of the XML being signed
        my $bin_digest    = $self->{digest_method}->( Encode::encode_utf8( $xml_canon ));
        my $digest        = encode_base64( $bin_digest, '' );
        print ("   Digest: $digest\n") if $DEBUG;

        # Display the ID of the XML being signed for debugging
        my $reference = $signid; #$self->{parser}->findvalue('//@ID', $xml);
        print ("   Reference URI: $reference\n") if $DEBUG;

        local $XML::LibXML::skipXMLDeclaration = $self->{ no_xml_declaration };

        my $signature_dom = $self->_load_xml($signature_xml);

        my $xpath = XML::LibXML::XPathContext->new($signature_dom);
        $xpath->registerNs('dsig', 'http://www.w3.org/2000/09/xmldsig#');
        $xpath->registerNs('ec', 'http://www.w3.org/2001/10/xml-exc-c14n#');

        # Canonicalize the SignedInfo to http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments
        # TODO Change the Canonicalization method in the xml fragment from _signedinfo_xml

        my ($signature_node) = $xpath->findnodes(
            '/dsig:Signature', $signature_xml);
        my ($signed_info_node) = $xpath->findnodes(
            '/dsig:Signature/dsig:SignedInfo',$signature_xml);

        # Add the digest value to the Signed info
        my ($digest_value_node) = $xpath->findnodes(
            '/dsig:Signature/dsig:SignedInfo/dsig:Reference/dsig:DigestValue', $signature_xml);
        $digest_value_node->removeChildNodes();
        $digest_value_node->appendText($digest);

        # At this point the SignedInfo includes the information
        # to allow us to use the _canonicalize_xml with the $signature_node
        my $signed_info_canon = $self->_canonicalize_xml($signed_info_node, $signature_node);

        # Calculate the signature of the Canonical Form of SignedInfo
        my $signature;
        if ($self->{key_type} eq 'dsa') {
            $signature = encode_base64( $self->_calc_dsa_signature( $signed_info_canon ), "\n" );
        } elsif ($self->{key_type} eq 'ecdsa') {
            $signature = encode_base64( $self->_calc_ecdsa_signature( $signed_info_canon ), "\n" );
        } elsif ($self->{key_type} eq 'rsa') {
            $signature = encode_base64( $self->_calc_rsa_signature( $signed_info_canon ), "\n" );
        } elsif (exists $PQ_ALGORITHM{ $self->{key_type} }) {
            $signature = encode_base64( $self->_calc_pq_signature( $signed_info_canon ), "\n" );
        } else {
            if ( defined $self->{ hmac_key } ) {
                $signature = encode_base64( $self->_calc_hmac_signature( $signed_info_canon ), "\n" );
            } else {
                die "No Signature signing method provided";
            }
        }

        # Add the Signature to the SignatureValue
        my ($signature_value_node) = $xpath->findnodes(
            '/dsig:Signature/dsig:SignatureValue', $signature_xml);
        $signature_value_node->removeChildNodes();
        $signature_value_node->appendText($signature);

        my $set = $xpath->findnodes('dsig:Signature');

        my $node = $set->get_node(1)->cloneNode( 1 );

        my $root = $dom->findnodes("//*[\@ID=\'$signid\']");

        my $loc = $root->shift();
        $loc->addChild($node);

        print ("\n\n\n SignatureValue:\n" . $signature_value_node . "\n\n\n") if $DEBUG;
    }

    return $dom->toString;
}

=head3 B<verify($xml)>

Returns true or false based upon whether the signature is valid or not.

When using XML::Sig exclusively to verify a signature, no key needs to be
specified during initialization given that the public key should be
transmitted with the signature.

XML::Sig checks all signature in the provided xml and will fail should any
signature pointing to an existing ID in the XML fail to verify.

Should there be a Signature included that does not point to an existing node
in the XML it is ignored and other Signaures are checked.  If there are no
other Signatures it will return false.

Arguments:
    $xml:     string XML string

Returns: string  Signed XML

=cut

sub verify {
    my $self = shift;
    delete $self->{signer_cert};
    delete $self->{verified_ids};
    delete $self->{verified_elements};
    my $xml = shift;

    my $dom = $self->_load_xml($xml);

    $self->{ parser } = XML::LibXML::XPathContext->new($dom);
    my $parser = $self->{ parser };
    $parser->registerNs('dsig', 'http://www.w3.org/2000/09/xmldsig#');
    $parser->registerNs('ec', 'http://www.w3.org/2001/10/xml-exc-c14n#');
    $parser->registerNs('saml', 'urn:oasis:names:tc:SAML:2.0:assertion');
    $parser->registerNs('ecdsa', 'http://www.w3.org/2001/04/xmldsig-more#');
    $parser->registerNs('dsig11', NS_DSIG11);
    $parser->registerNs('dsigmore26', NS_DSIG_MORE_26);

    my $signature_nodeset = $parser->findnodes('//dsig:Signature');

    my $key_to_verify;
    if ($self->{id_attr}) {
        if ($self->{ns}) {
            foreach (keys %{$self->{ns}}) {
                $parser->registerNs($_, $self->{ns}{$_});
            }
        }
        $key_to_verify = $self->_get_ids_to_sign();
    }

    my $numsigs = $signature_nodeset->size();
    print ("NodeSet Size: $numsigs\n") if $DEBUG;

    die 'XML::Sig - XML does not include any signatures' if $numsigs <= 0;

    # References actually verified.  $numsigs counts Signature elements
    # present, not signatures verified - the loop below skips some before
    # any cryptographic check runs.
    my @verified;

    # Loop through each Signature in the document checking each
    my $i;
    while (my $signature_node = $signature_nodeset->shift()) {
        $i++;
        print ("\nSignature $i\n") if $DEBUG;

        # Get SignedInfo Reference ID
        my $reference = $parser->findvalue(
            'dsig:SignedInfo/dsig:Reference/@URI', $signature_node);
        $reference =~ s/#//g;

        if ($reference !~ $NCName) {
            croak ("SignedInfo Reference URI is invalid");
        }

        print("   Reference URI: $reference\n") if $DEBUG;

        if ($key_to_verify && $key_to_verify ne $reference) {
            print ("Skipping reference URI: $reference, does not match required option\n") if $DEBUG;
            next;
        }


        # The reference ID must point to exactly ONE element in the document.
        # If zero, the signature signs nothing.  If more than one, the
        # document is ambiguous and vulnerable to XML Signature Wrapping
        # (XSW) attacks - the signature could validate against one element
        # while a caller extracts a different element with the same ID.
        # See USENIX Security 2012 "On Breaking SAML" (Somorovsky et al)
        # and CVE-2025-29774 (xml-crypto).
        my $ref_nodes = $self->{ parser }->findnodes(
            '//*[@ID=\''. $reference . '\']');
        my $ref_count = $ref_nodes->size();
        if ($ref_count == 0) {
            print "   Signature reference $reference is not signing anything in this xml\n"
                if $DEBUG;
            if ($numsigs <= 1) {
                return 0;
            }
            else {
                next;
            }
        }

        if ($ref_count > 1) {
            print "   Signature reference $reference matches $ref_count elements - rejecting (XSW mitigation)\n"
                if $DEBUG;
            return 0;
        }

        # Get SignedInfo DigestMethod Algorithim
        my $digest_method = $parser->findvalue(
                'dsig:SignedInfo/dsig:Reference/dsig:DigestMethod/@Algorithm', $signature_node);
        $digest_method =~ s/^.*[#]//;
        # The name comes from the document: allow-list it before use
        $self->{digest_method} = _hash_function($digest_method);
        print ("   Digest Method: $digest_method\n") if $DEBUG;

        # Get the DigestValue used to verify Canonical XML
        # Note that the digest may have embedded newlines in the XML
        # Decode the base64 and encode it with no newlines
        my $refdigest = encode_base64(decode_base64(_trim($parser->findvalue(
                'dsig:SignedInfo/dsig:Reference/dsig:DigestValue', $signature_node))), "");
        print ("   Digest Value: $refdigest\n") if $DEBUG;

        # Get the SignatureValue used to verify the SignedInfo
        my $signature = _trim($parser->findvalue('dsig:SignatureValue', $signature_node));
        print ("   Signature: $signature\n") if $DEBUG;

        # Get SignatureMethod Algorithim
        my $signature_method = $parser->findvalue(
                'dsig:SignedInfo/dsig:SignatureMethod/@Algorithm', $signature_node);
        delete $self->{pq_alg};
        delete $self->{pq_context};
        if (exists $PQ_SIGNATURE_METHOD{$signature_method}) {
            # ML-DSA or SLH-DSA: the full URI is allow-listed and there is
            # no separate hash algorithm
            $self->{pq_alg}     = $PQ_SIGNATURE_METHOD{$signature_method};
            $self->{sig_method} = undef;
            $self->{sig_hash}   = undef;
            print ("   SignatureMethod: $self->{pq_alg}\n") if $DEBUG;

            my $context = $self->_verify_signature_context($signature_node);
            return 0 unless defined $context;
            $self->{pq_context} = $context;
        }
        else {
            # A SignatureContext is only permitted with the algorithms above
            if ($parser->exists(
                    'dsig:SignedInfo/dsig:SignatureMethod/dsigmore26:SignatureContext',
                    $signature_node)) {
                print ("   SignatureContext is not permitted with $signature_method\n") if $DEBUG;
                return 0;
            }

            $signature_method =~ s/^.*[#]//;
            $signature_method =~ s/^rsa-//;
            $signature_method =~ s/^dsa-//;
            $signature_method =~ s/^ecdsa-//;
            $signature_method =~ s/^hmac-//;

            # The name comes from the document: allow-list it before use
            $self->{sig_method} = _hash_function($signature_method);
            $self->{ sig_hash } = $signature_method;
            print ("   SignatureMethod: $signature_method\n") if $DEBUG;
        }

        # Get the SignedInfo and obtain its Canonical form
        my ($signed_info) = $parser->findnodes('dsig:SignedInfo', $signature_node);
        my $signed_info_canon = $self->_canonicalize_xml($signed_info, $signature_node);

        print "$signed_info_canon\n" if $DEBUG;

        # If a cert was provided to XML::Sig->new() use it to
        # verify the SignedInfo signature
        if (defined $self->{cert_obj}) {
            # use the provided cert to verify
            unless ($self->_verify_x509_cert($self->{cert_obj},$signed_info_canon,$signature)) {
                print ("not verified by x509\n") if $DEBUG;
                return 0;
            }
        }
        elsif (!defined $self->{cert_obj} && defined $self->{ hmac_key }) {
            if (defined $self->{pq_alg}) {
                print ("   $self->{pq_alg} signature cannot be verified with an HMAC key\n") if $DEBUG;
                return 0;
            }
            # use the provided hmac key to verify
            unless ($self->_verify_hmac($signed_info_canon,$signature)) {
                print "not verified by hmac-" . $self->{ sig_hash }, "\n" if $DEBUG;
                return 0;
            }
        }
        # Extract the XML provided certificate and use it to
        # verify the SignedInfo signature
        else {
            # extract the certficate or key from the document
            my %verify_dispatch = (
                'X509Data' => '_verify_x509',
                'RSAKeyValue' => '_verify_rsa',
                'DSAKeyValue' => '_verify_dsa',
                'ECDSAKeyValue' => '_verify_ecdsa',
                'DEREncodedKeyValue' => '_verify_der_encoded_key',
            );
            # XML Signature 1.1 places DEREncodedKeyValue directly in
            # KeyInfo; some implementations put it inside KeyValue
            my %keyinfo_xpath = (
                'X509Data' => 'dsig:KeyInfo/dsig:X509Data',
                'RSAKeyValue' => 'dsig:KeyInfo/dsig:KeyValue/dsig:RSAKeyValue',
                'DSAKeyValue' => 'dsig:KeyInfo/dsig:KeyValue/dsig:DSAKeyValue',
                'ECDSAKeyValue' => 'dsig:KeyInfo/dsig:KeyValue/dsig:ECDSAKeyValue',
                'DEREncodedKeyValue' => 'dsig:KeyInfo/dsig11:DEREncodedKeyValue'
                    . ' | dsig:KeyInfo/dsig:KeyValue/dsig11:DEREncodedKeyValue',
            );
            my $keyinfo_nodeset;
            foreach my $key_info_sig_type ( qw/X509Data RSAKeyValue DSAKeyValue ECDSAKeyValue DEREncodedKeyValue/ ) {
                $keyinfo_nodeset = $parser->find(
                        $keyinfo_xpath{$key_info_sig_type}, $signature_node);
                if ( $keyinfo_nodeset->size ) {
                    my $verify_method = $verify_dispatch{$key_info_sig_type};
                    print ("   Verify Method: $verify_method\n") if $DEBUG;
                    # An ML-DSA or SLH-DSA key is only carried in X509Data
                    # or DEREncodedKeyValue
                    if ( defined $self->{pq_alg}
                        && $key_info_sig_type ne 'X509Data'
                        && $key_info_sig_type ne 'DEREncodedKeyValue' ) {
                        print ("$key_info_sig_type cannot carry a $self->{pq_alg} key\n") if $DEBUG;
                        return 0;
                    }
                    if ( ! $self->$verify_method($keyinfo_nodeset->get_node(0),
                            $signed_info_canon, $signature) ) {
                        print ("keyinfo_nodeset->get_node: " . $keyinfo_nodeset->get_node(0) . "\n") if $DEBUG;
                        print ("Failed to verify using $verify_method\n") if $DEBUG;
                        return 0;
                    } else {
                        print ("Success Verifying\n") if $DEBUG;
                    }
                    last;
                }
            }
            die "Unrecognized key type or no KeyInfo in document" unless (
                $keyinfo_nodeset && $keyinfo_nodeset->size > 0);
        }

        # Signature of SignedInfo was verified above now obtain the
        # Canonical form of the XML and verify the DigestValue of the XML

        # Remove the Signature from the signed XML
        my $signed_xml = $self->_get_signed_xml( $signature_node );
        $signed_xml->removeChild( $signature_node );

        # Obtain the Canonical form of the XML
        my $canonical = $self->_transform($signed_xml, $signature_node);

        # Add the $signature_node back to the $signed_xml to allow other
        # signatures to be validated if they exist
        $signed_xml->addChild( $signature_node );

        print ( "    Canonical XML:  " . $canonical ."\n") if $DEBUG;

        # Obtain the DigestValue of the Canonical XML
        my $digest = $self->{digest_method}->(Encode::encode_utf8($canonical));

        print ( "    Reference Digest:  " . _trim($refdigest) ."\n") if $DEBUG;

        print ( "    Calculated Digest: ". _trim(encode_base64($digest, '')) ."\n") if $DEBUG;

        # Return 0 - fail verification on the first XML signature that fails
        return 0 unless ($refdigest eq _trim(encode_base64($digest, '')));

        push @verified, { id => $reference, element => $signed_xml };

        print ( "Signature $i Valid\n") if $DEBUG;
    }

    # Every signature was skipped, so nothing was verified.
    if (!@verified) {
        print ("   No signature in the document was verified\n") if $DEBUG;
        return 0;
    }

    $self->{verified_ids}      = [ map { $_->{id} } @verified ];
    $self->{verified_elements} = [ map { $_->{element} } @verified ];

    return 1;
}

=head3 B<signer_cert()>

Following a successful verify with an X509 certificate, returns the
signer's certificate as embedded in the XML document for verification
against a CA certificate. The certificate is returned as a
Crypt::OpenSSL::X509 object.

Arguments: none

Returns: Crypt::OpenSSL::X509: Certificate used to sign the XML

=cut

sub signer_cert {
    my $self = shift;
    return $self->{signer_cert};
}

=head3 B<verified_ids()>

Following a successful verify, returns an ARRAY reference of the ID
attribute values that were covered by a verified signature - that is, the
Reference URIs whose digests were checked and matched.

Callers that extract a specific element from a verified document (for
example C<//saml:Assertion>) should confirm that the element's ID appears
in this list.  Without that check the element acted on may not be the
element that was signed, which is the basis of the XML Signature Wrapping
(XSW) attack class.

    if ($sig->verify($xml)) {
        my %signed = map { $_ => 1 } @{ $sig->verified_ids };
        die "element was not signed"
            unless $signed{ $element->getAttribute('ID') };
    }

Arguments: none

Returns: ARRAY reference of ID strings.  Empty after a failed verify or
before verify is called.

=cut

sub verified_ids {
    my $self = shift;
    return $self->{verified_ids} || [];
}

=head3 B<verified_elements()>

Following a successful verify, returns an ARRAY reference of the
XML::LibXML::Element objects that were covered by a verified signature,
in the order the signatures were processed.

This is the safer counterpart to C<verified_ids()>: rather than
re-extracting an element from the document and checking its ID, work
directly from the elements returned here and no re-extraction step exists
to get wrong.

    if ($sig->verify($xml)) {
        for my $el (@{ $sig->verified_elements }) {
            my @attrs = $el->findnodes('.//saml:Attribute');
        }
    }

Note that the returned elements are live nodes in the document parsed by
C<verify()> and still contain their C<Signature> child, which verify()
detaches and reattaches during canonicalization.  Reattachment appends,
so a Signature that was not the last child originally will have moved to
the end.

Arguments: none

Returns: ARRAY reference of XML::LibXML::Element objects.  Empty after a
failed verify or before verify is called.

=cut

sub verified_elements {
    my $self = shift;
    return $self->{verified_elements} || [];
}

##
## _get_ids_to_sign()
##
## Arguments:
##
## Returns: array Value of ID attributes from XML
##
## Finds all the values of the ID attributes in the XML
## and return them in reverse order found.  Reverse order
## assumes that the Signatures should be performed on lower
## Nodes first.
##
sub _get_ids_to_sign {
    my $self = shift;
    my $parser = $self->{parser};
    if ($self->{id_attr}) {
        my $nodes = $parser->findnodes($self->{id_attr});
        if ($nodes->size == 0) {
            die "Unable to find an attribute node with $self->{id_attr}";
        }
        my $node = $nodes->get_node(1);
        my $id = $node->getAttribute('ID');
        if ($id !~ $NCName) {
            croak ("XML ID format is invalid (should match '$NCName'");
        }
        return $node->getAttribute('ID');

    }

    my $nodes = $parser->findnodes('//@ID');
    return $nodes->reverse->map(
        sub {
            my $val = $_->getValue;
            if ($val !~ $NCName) {
                croak ("XML ID format is invalid (should match '$NCName'");
            }
            defined($val) && length($val) && $val;
        }
    );
}

##
## _get_xml_to_sign()
##
## Arguments:
##    $id:     string ID of the Node for the XML to retrieve
##
## Returns: XML NodeSet to sign
##
## Find the XML node with the ID = $id and return the
## XML NodeSet
##
sub _get_xml_to_sign {
    my $self = shift;
    my $id = shift;
    die "You cannot sign an XML document without identifying the element to sign with an ID attribute" unless $id;

    my $xpath = "//*[\@ID='$id']";
    my ($node) = $self->_get_node( $xpath );
    return $node;
}

##
## _get_signed_xml($context)
##
## Arguments:
##    $context:     string XML NodeSet used as context
##
## Returns: XML NodeSet for with ID equal to the URI
##
## Find the XML node with the ID = $URI and return the
## XML NodeSet
##
sub _get_signed_xml {
    my $self = shift;
    my ($context) = @_;

    my $id = $self->{parser}->findvalue('./dsig:SignedInfo/dsig:Reference/@URI', $context);
    $id =~ s/^#//;
    if ($id !~ $NCName) {
        croak ("SignedInfo Reference URI is invalid");
    }

    print ("    Signed XML id: $id\n") if $DEBUG;

    $self->{'sign_id'} = $id;
    my $xpath = "//*[\@ID='$id']";
    return $self->_get_node( $xpath, $context );
}

##
## _transform($xml, $context)
##
## Arguments:
##    $xml:     string XML NodeSet
##    $context: string XML Context
##
## Returns: string  Transformed XML
##
## Canonicalizes/Transforms xml based on the Transforms
## from the SignedInfo.
##
sub _transform {
    my $self = shift;
    my ($xml, $context) = @_;

    $context->setNamespace( 'http://www.w3.org/2000/09/xmldsig#', 'dsig' );
    my $transforms = $self->{parser}->find(
        'dsig:SignedInfo/dsig:Reference/dsig:Transforms/dsig:Transform',
        $context
    );

    print "_transform\n" if $DEBUG;
    foreach my $node ($transforms->get_nodelist) {
        my $alg = $node->getAttribute('Algorithm');

        print "    Algorithm: $alg\n" if $DEBUG;
        if ($alg eq TRANSFORM_ENV_SIG) {
            # TODO the xml being passed here currently has the
            # Signature removed.  May be better to do it all here
            next;
        }
        elsif ($alg eq TRANSFORM_C14N) {
            print "        toStringC14N" if $DEBUG;
            $xml = $xml->toStringC14N();
        }
        elsif ($alg eq TRANSFORM_C14N_COMMENTS) {
            print "        toStringC14N(1)" if $DEBUG;
            $xml = $xml->toStringC14N(1);
        }
        elsif ($alg eq TRANSFORM_EXC_C14N) {
            my @prefixlist = $self->_find_prefixlist($node);
            print "        toStringEC14N(0, '', @prefixlist)\n" if $DEBUG;
            $xml = $xml->toStringEC14N(0, '', \@prefixlist);
        }
        elsif ($alg eq TRANSFORM_EXC_C14N_COMMENTS) {
            my @prefixlist = $self->_find_prefixlist($node);
            print "        toStringEC14N(1, '', @prefixlist)\n" if $DEBUG;
            $xml = $xml->toStringEC14N(1, '', \@prefixlist);
        }
        else {
            die "Unsupported transform: $alg";
        }
    }
    return $xml;
}

##
## _find_prefixlist($node)
##
## Arguments:
##    $node:    string XML NodeSet
##
## Returns: ARRAY of prefix lists
##
## Generate an array of prefix lists defined in InclusiveNamespaces
##
sub _find_prefixlist {
    my $self = shift;
    my ($node) = @_;
    my @children = $node->getChildrenByLocalName('InclusiveNamespaces');

    my $prefixlist = '';
    foreach my $child (@children) {
        if ($child) {
            $prefixlist .= $child->getAttribute('PrefixList');
        }
        $prefixlist .= ' ';
    }
    return split / /, $prefixlist;
}

##
## _verify_rsa($context,$canonical,$sig)
##
## Arguments:
##    $context:     string XML Context to use
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encode of RSA Signature
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify the RSA signature of Canonical XML
##
sub _verify_rsa {
    my $self = shift;
    my ($context,$canonical,$sig) = @_;

    eval {
        require Crypt::PK::RSA;
    };
    confess "Crypt::PK::RSA needs to be installed so
                that we can handle X509 certificates" if $@;
    my $parser = $self->{parser};
    # Generate Public Key from XML
    my $mod = _trim($parser->findvalue('dsig:Modulus', $context));
    my $modBin = decode_base64( $mod );
    my $exp = _trim($parser->findvalue('dsig:Exponent', $context));
    my $expBin = decode_base64( $exp );
    my $n = unpack("H*", $modBin);
    my $e = unpack("H*", $expBin);

    my $pk = Crypt::PK::RSA->new();
    my $rsa_pub = $pk->import_key({N => $n, e => $e});
    # Decode signature and verify
    my $bin_signature = decode_base64($sig);

    return 1 if ($rsa_pub->verify_message( $bin_signature, $canonical, $self->{ sig_hash }, "v1.5"));
    return 0;
}

##
## _clean_x509($cert)
##
## Arguments:
##    $cert:     string Certificate in base64 from XML
##
## Returns: string  Certificate in Valid PEM format
##
## Reformats Certifcate string into PEM format 64 characters
## with proper header and footer
##
sub _clean_x509 {
    my $self = shift;
    my ($cert) = @_;

    $cert = $cert->value() if(ref $cert);
    chomp($cert);

    # rewrap the base64 data from the certificate; it may not be
    # wrapped at 64 characters as PEM requires
    $cert =~ s/\n//g;

    my @lines;
    while (length $cert > 64) {
            push @lines, substr $cert, 0, 64, '';
        }
    push @lines, $cert;

    $cert = join "\n", @lines;

    $cert = "-----BEGIN CERTIFICATE-----\n" . $cert . "\n-----END CERTIFICATE-----\n";
    return $cert;
}

##
## _verify_x509($context,$canonical,$sig)
##
## Arguments:
##    $context:     string XML Context to use
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encode of RSA Signature
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify the RSA signature of Canonical XML using an X509
##
sub _verify_x509 {
    my $self = shift;
    my ($context,$canonical,$sig) = @_;

    eval {
        require Crypt::OpenSSL::X509;
    };
    confess "Crypt::OpenSSL::X509 needs to be installed so that we can handle X509 certificates" if $@;

    # Generate Public Key from XML
    my $certificate = _trim($self->{parser}->findvalue('dsig:X509Certificate', $context));

    # This is added because the X509 parser requires it for self-identification
    $certificate = $self->_clean_x509($certificate);

    my $cert = Crypt::OpenSSL::X509->new_from_string($certificate);

    return $self->_verify_x509_cert($cert, $canonical, $sig);
}

##
## _verify_x509_cert($cert,$canonical,$sig)
##
## Arguments:
##    $cert:        string X509 Certificate
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encode of [EC|R]SA Signature
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify the X509 signature of Canonical XML
##
sub _verify_x509_cert {
    my $self = shift;
    my ($cert, $canonical, $sig) = @_;

    # Decode signature and verify
    my $bin_signature = decode_base64($sig);

    # key_alg_name is 'ML-DSA-65', 'SLH-DSA-SHA2-128s' and so on for
    # post-quantum keys: lower cased it is the XML::Sig key type
    my $cert_key_type = lc $cert->key_alg_name;

    if (defined $self->{pq_alg} || exists $PQ_ALGORITHM{$cert_key_type}) {
        # The certificate key and the SignatureMethod must name the same
        # parameter set
        if (!defined $self->{pq_alg} || $self->{pq_alg} ne $cert_key_type) {
            print ("   certificate key $cert_key_type does not match the SignatureMethod\n") if $DEBUG;
            return 0;
        }

        _assert_pq_installed($cert_key_type);
        my $pkey = $self->_pq_public_key_from_cert($cert);
        if ($self->_pq_verify($pkey, $cert_key_type, $bin_signature,
                $canonical, $self->{pq_context})) {
            $self->{signer_cert} = $cert;
            return 1;
        }
        return 0;
    }

    if ($cert->key_alg_name eq 'id-ecPublicKey') {
        eval {require Crypt::PK::ECC; CryptX->VERSION('0.036'); 1}
        or confess "Crypt::PK::ECC 0.036+ needs to be installed so
             that we can handle ECDSA signatures";
        my $ecdsa_pub = Crypt::PK::ECC->new(\$cert->pubkey);

        my $ecdsa_hash = $self->{rsa_hash};

        # Signature is stored as the concatenation of r and s.
        # verify_message_rfc7518 expects that format
        if ($ecdsa_pub->verify_message_rfc7518( $bin_signature, $canonical, uc($self->{sig_hash}) )) {
            $self->{signer_cert} = $cert;
            return 1;
        }
    }
    elsif ($cert->key_alg_name eq 'dsaEncryption') {
        confess "Crypt::OpenSSL::DSA >= 0.20 needs to be installed so
                    that we can handle DSA X509 certificates" if ! $self->check_dsa_version();

        my $dsa_pub  = Crypt::OpenSSL::DSA->read_pub_key_str( $cert->pubkey );
        my $sig_size = ($dsa_pub->get_sig_size - 8)/2;
        #my ($r, $s) = unpack('a20a20', $bin_signature);
        my $unpk = "a" . $sig_size . "a" . $sig_size;
        my ($r, $s) = unpack($unpk, $bin_signature);

        # Create a new Signature Object from r and s
        my $sigobj = Crypt::OpenSSL::DSA::Signature->new();
        $sigobj->set_r($r);
        $sigobj->set_s($s);

        if ($dsa_pub->do_verify($self->{sig_method}->($canonical), $sigobj)) {
            $self->{signer_cert} = $cert;
            return 1;
        }
    }
    else {
        eval {
            require Crypt::PK::RSA;
        };
        confess "Crypt::PK::RSA needs to be installed so
                    that we can handle X509 certificates" if $@;

        my $pk = Crypt::PK::RSA->new();
        my $rsa_pub = $pk->import_key(\$cert->pubkey);

        # If successful verify, store the signer's cert for validation
        if ($rsa_pub->verify_message( $bin_signature, $canonical, $self->{sig_hash}, 'v1.5' )) {
            $self->{signer_cert} = $cert;
            return 1;
        }
    }

    return 0;
}

##
## _zero_fill_buffer($bits)
##
## Arguments:
##    $bits:     number of bits to set to zero
##
## Returns: Zero filled bit buffer of size $bits
##
## Create a buffer with all bits set to 0
##
sub _zero_fill_buffer {
    my $bits = shift;
    # set all bit to zero
    my $v = '';
    for (my $i = 0; $i < $bits; $i++) {
        vec($v, $i, 1) = 0;
    }
    return $v;
}

##
## _concat_dsa_sig_r_s(\$buffer,$r,$s)
##
## Arguments:
##    $buffer:      Zero Filled bit buffer
##    $r:           octet stream
##    $s:           octet stream
##
## Combine r and s components of DSA signature
##
sub _concat_dsa_sig_r_s {

    my ($buffer, $r, $s, $sig_size) = @_;
    my $bits_r = (length($r)*8)-1;
    my $bits_s = (length($s)*8)-1;

    my $halfsize = $sig_size / 2;

    # Place $s right justified in $v starting at bit 319
    for (my $i = $bits_s; $i >=0; $i--) {
        vec($$buffer, $halfsize + $i + (($halfsize -1) - $bits_s) , 1) = vec($s, $i, 1);
    }

    # Place $r right justified in $v starting at bit 159
    for (my $i = $bits_r; $i >= 0 ; $i--) {
        vec($$buffer, $i + (($halfsize -1) - $bits_r) , 1) = vec($r, $i, 1);
    }

}

##
## assert_dsa_installed
##
## Arguments:
##
## Returns: croak if unable to load Crypt::OpenSSL::DSA
##
## Verify that Crypt::OpenSSL::DSA is installed
##
sub _assert_dsa_installed {
    my $self = shift;
    try {
        require Crypt::OpenSSL::DSA;
    } catch {
        croak "Crypt::OpenSSL::DSA is not installed";
    };
}

##
## check_dsa_version
##
## Arguments:
##
## Returns: integer (1 True, 0 False) if Correct version of Crypt::OpenSSL::DSA is installed
##
## Verify the required Crypt::OpenSSL::DSA is installed
##
=head3 B<check_dsa_version()>

Verify the required Crypt::OpenSSL::DSA is installed

Arguments: none

Returns: integer (1 True, 0 False) if a valid version of
Crypt::OpenSSL::DSA is installed

=cut
sub check_dsa_version {
    my $self = shift;
    my $ver;
    try {
        XML::Sig::_assert_dsa_installed;
        $ver = Crypt::OpenSSL::DSA->VERSION;
    } catch {
        return 0;
    };

    if ( (!defined $ver) || (version->parse($ver) lt version->parse('0.20')) ){
        return 0;
    }
    return 1;
}

##
## _verify_dsa($context,$canonical,$sig)
##
## Arguments:
##    $context:     string XML Context to use
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encode 40 byte string of r and s
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify the DSA signature of Canonical XML
##
sub _verify_dsa {
    my $self = shift;
    my ($context,$canonical,$sig) = @_;


    confess "Crypt::OpenSSL::DSA >= 0.20 needs to be installed so
                    that we can handle DSA signatures" if ! $self->check_dsa_version();

    my $parser = $self->{parser};
    # Generate Public Key from XML
    my $p = decode_base64(_trim($parser->findvalue('dsig:P', $context)));
    my $q = decode_base64(_trim($parser->findvalue('dsig:Q', $context)));
    my $g = decode_base64(_trim($parser->findvalue('dsig:G', $context)));
    my $y = decode_base64(_trim($parser->findvalue('dsig:Y', $context)));
    my $dsa_pub = Crypt::OpenSSL::DSA->new();
    $dsa_pub->set_p($p);
    $dsa_pub->set_q($q);
    $dsa_pub->set_g($g);
    $dsa_pub->set_pub_key($y);

    # Decode signature and verify
    my $bin_signature = decode_base64($sig);

    # https://www.w3.org/TR/2002/REC-xmldsig-core-20020212/#sec-SignatureAlg
    # The output of the DSA algorithm consists of a pair of integers
    # The signature value consists of the base64 encoding of the
    # concatenation of r and s in that order ($r . $s)
    # Binary Signature is stored as a concatenation of r and s
    my $sig_size = ($dsa_pub->get_sig_size - 8)/2;
    my $unpk = "a" . $sig_size . "a" . $sig_size;
    my ($r, $s) = unpack($unpk, $bin_signature);

    # Create a new Signature Object from r and s
    my $sigobj = Crypt::OpenSSL::DSA::Signature->new();
    $sigobj->set_r($r);
    $sigobj->set_s($s);

    # DSA signatures are limited to a message body of 20 characters, so a sha1 digest is taken
    return 1 if ($dsa_pub->do_verify( $self->{sig_method}->($canonical),  $sigobj ));
    return 0;
}

##
## _verify_ecdsa($context,$canonical,$sig)
##
## Arguments:
##    $context:     string XML Context to use
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encoded
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify the ECDSA signature of Canonical XML
##
sub _verify_ecdsa {
    my $self = shift;
    my ($context,$canonical,$sig) = @_;

    my $parser = $self->{parser};
    eval {require Crypt::PK::ECC; CryptX->VERSION('0.036'); 1}
    or confess "Crypt::PK::ECC 0.036+ needs to be installed so
             that we can handle ECDSA signatures";
    # Generate Public Key from XML
    my $oid = _trim($parser->findvalue('.//dsig:NamedCurve/@URN', $context));

    use URI ();
    my $u1 = URI->new($oid);
    $oid = $u1->nss;

    my %curve_name = (
        '1.2.840.10045.3.1.1'   => 'secp192r1',
        '1.3.132.0.33'          => 'secp224r1',
        '1.2.840.10045.3.1.7'   => 'secp256r1',
        '1.3.132.0.34'          => 'secp384r1',
        '1.3.132.0.35'          => 'secp521r1',
        '1.3.36.3.3.2.8.1.1.1'  => 'brainpoolP160r1',
        '1.3.36.3.3.2.8.1.1.3'  => 'brainpoolP192r1',
        '1.3.36.3.3.2.8.1.1.5'  => 'brainpoolP224r1',
        '1.3.36.3.3.2.8.1.1.7'  => 'brainpoolP256r1',
        '1.3.36.3.3.2.8.1.1.9'  => 'brainpoolP320r1',
        '1.3.36.3.3.2.8.1.1.11' => 'brainpoolP384r1',
        '1.3.36.3.3.2.8.1.1.13' => 'brainpoolP512r1',
    );

    my $x = $parser->findvalue('.//dsig:PublicKey/dsig:X/@Value', $context);
    my $y = $parser->findvalue('.//dsig:PublicKey/dsig:Y/@Value', $context);

    my $ecdsa_pub = Crypt::PK::ECC->new();

    $ecdsa_pub->import_key({
        kty => "EC",
        curve_name => $curve_name{ $oid },
        pub_x   => $x,
        pub_y   => $y,
    });

    my $bin_signature = decode_base64($sig);

    # verify_message_rfc7518 is used to verify signature stored as a
    # concatenation of integers r and s
    return 1 if ($ecdsa_pub->verify_message_rfc7518(
                    $bin_signature,
                    $canonical,
                    uc($self->{sig_hash}))
                );
    return 0;
}

##
## _verify_hmac($canonical, $sig)
##
## Arguments:
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encode of HMAC Signature
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify the HMAC signature of Canonical XML
##
sub _verify_hmac {
    my $self = shift;
    my ($canonical, $sig) = @_;

    # Decode signature and verify
    my $bin_signature = decode_base64($sig);
    use Crypt::Mac::HMAC qw( hmac );
    if ( defined $self->{ hmac_key } ) {
        print ("    Verifying SignedInfo using hmac-", $self->{ sig_hash }, "\n") if $DEBUG;
        # _calc_hmac_signature dies on an unsupported hash algorithm
        return ($bin_signature eq $self->_calc_hmac_signature( $canonical )) ? 1 : 0;

    } else {
        return 0;
    }
}

##
## _get_node($xpath, context)
##
## Arguments:
##    $xpath:       string XML XPath to use
##    $context:     string XML context
##
## Returns: string  XML NodeSet
##
## Return a NodeSet based on the xpath string
##
sub _get_node {
    my $self = shift;
    my ($xpath, $context) = @_;
    my $parser = $self->{parser};
    my $nodeset;
    if ($context) {
         $nodeset = $parser->find($xpath, $context);
    } else {
         $nodeset = $parser->find($xpath);
    }
    foreach my $node ($nodeset->get_nodelist) {
        return $node;
    }
}

##
## _trim($string)
##
## Arguments:
##    $string:      string String to remove whitespace
##
## Returns: string  Trimmed String
##
## Trim the whitespace from the begining and end of the string
##
sub _trim {
    my $string = shift;
    $string =~ s/^\s+//;
    $string =~ s/\s+$//;
    return $string;
}

##
## _load_ecdsa_key($key_text)
##
## Arguments:
##    $key_text:    string ECDSA Private Key as String
##
## Returns: nothing
##
## Populate:
##   self->{KeyInfo}
##   self->{key_obj}
##   self->{key_type}
##
sub _load_ecdsa_key {
    my $self = shift;
    my $key_text = shift;

    eval {require Crypt::PK::ECC; CryptX->VERSION('0.036'); 1}
    or confess "Crypt::PK::ECC 0.036+ needs to be installed so
             that we can handle ECDSA signatures";

    my $ecdsa_key = Crypt::PK::ECC->new(\$key_text);

    if ( $ecdsa_key ) {
        $self->{ key_obj } = $ecdsa_key;

        my $key_hash    = $ecdsa_key->key2hash;

        my $oid         = $key_hash->{ curve_oid };
        my $x           = $key_hash->{ pub_x };
        my $y           = $key_hash->{ pub_y };

        $self->{KeyInfo} = "<dsig:KeyInfo>
                             <dsig:KeyValue>
                                <dsig:ECDSAKeyValue>
                                    <dsig:DomainParameters>
                                        <dsig:NamedCurve URN=\"urn:oid:$oid\" />
                                    </dsig:DomainParameters>
                                    <dsig:PublicKey>
                                        <dsig:X Value=\"$x\" />
                                        <dsig:Y Value=\"$y\" />
                                    </dsig:PublicKey>
                                </dsig:ECDSAKeyValue>
                             </dsig:KeyValue>
                            </dsig:KeyInfo>";
        $self->{key_type} = 'ecdsa';
    }
    else {
        confess "did not get a new Crypt::PK::ECC object";
    }
}

##
## _pq_available()
##
## Returns: integer (1 True, 0 False) if Crypt::OpenSSL3 can be loaded
##
sub _pq_available {
    return eval { require Crypt::OpenSSL3; 1 } ? 1 : 0;
}

##
## _assert_pq_installed($type)
##
## Arguments:
##    $type:    string key type (ml-dsa-65, slh-dsa-sha2-128s, ...)
##
## Returns: nothing, confesses unless Crypt::OpenSSL3 is installed
##
sub _assert_pq_installed {
    my ($type) = @_;

    _pq_available()
        or confess "Crypt::OpenSSL3 needs to be installed so that we can
             handle $PQ_ALGORITHM{$type} signatures";
    return;
}

##
## _pq_error()
##
## Returns: string  the most recent OpenSSL error
##
sub _pq_error {
    my $error = Crypt::OpenSSL3::get_error();
    return $error ? $error->error_string : 'unknown error';
}

##
## _pq_bio($text)
##
## Arguments:
##    $text:    string PEM or other text
##
## Returns: Crypt::OpenSSL3::BIO holding the text
##
sub _pq_bio {
    my ($text) = @_;

    my $bio = Crypt::OpenSSL3::BIO->new_mem;
    $bio->write($text);
    return $bio;
}

##
## _pq_signature_algorithm($type)
##
## Arguments:
##    $type:    string key type (ml-dsa-65, slh-dsa-sha2-128s, ...)
##
## Returns: Crypt::OpenSSL3::Signature for the algorithm
##
## Confesses when the OpenSSL in use does not provide the algorithm
## (OpenSSL 3.5 or later is required)
##
sub _pq_signature_algorithm {
    my ($type) = @_;

    _assert_pq_installed($type);
    my $algorithm = Crypt::OpenSSL3::Signature->fetch($PQ_ALGORITHM{$type});
    confess "OpenSSL does not provide $PQ_ALGORITHM{$type}
             (OpenSSL 3.5 or later is required)" unless $algorithm;
    return $algorithm;
}

##
## _pq_context_params($context)
##
## Arguments:
##    $context:    string context string, possibly undef or empty
##
## Returns: hash reference of signature parameters
##
sub _pq_context_params {
    my ($context) = @_;

    return { 'context-string' => $context }
        if defined $context && length $context;
    return {};
}

##
## _pq_key_type($key_text)
##
## Arguments:
##    $key_text:    string PKCS#8 private key as PEM
##
## Returns: string key type (ml-dsa-65, ...) if the key is an ML-DSA or
##          SLH-DSA key, otherwise undef.  Also undef when Crypt::OpenSSL3
##          is not installed, so that other keys load as before.
##
sub _pq_key_type {
    my ($key_text) = @_;

    return unless _pq_available();

    my $pkey = Crypt::OpenSSL3::PKey->read_pem_private_key(_pq_bio($key_text));
    Crypt::OpenSSL3::clear_error();
    return unless $pkey;

    my $type = lc $pkey->get_type_name;
    return exists $PQ_ALGORITHM{$type} ? $type : undef;
}

##
## _pq_public_key_from_cert($cert)
##
## Arguments:
##    $cert:    Crypt::OpenSSL::X509 certificate
##
## Returns: Crypt::OpenSSL3::PKey public key of the certificate
##
sub _pq_public_key_from_cert {
    my $self = shift;
    my ($cert) = @_;

    my $x509 = Crypt::OpenSSL3::X509->read_pem(_pq_bio($cert->as_string))
        or confess "Unable to read certificate: " . _pq_error();
    my $pkey = $x509->get_pubkey
        or confess "Unable to read certificate public key: " . _pq_error();
    return $pkey;
}

##
## _pq_sign($pkey, $type, $data, $context)
##
## Arguments:
##    $pkey:       Crypt::OpenSSL3::PKey private key
##    $type:       string key type (ml-dsa-65, ...)
##    $data:       string data to sign
##    $context:    string context string or undef
##
## Returns: string  raw signature
##
sub _pq_sign {
    my $self = shift;
    my ($pkey, $type, $data, $context) = @_;

    my $algorithm = _pq_signature_algorithm($type);
    my $ctx = Crypt::OpenSSL3::PKey::Context->new($pkey);
    # ML-DSA and SLH-DSA sign the whole message in one call
    $ctx->sign_message_init($algorithm, _pq_context_params($context))
        or confess "Unable to initialise $PQ_ALGORITHM{$type} signing: " . _pq_error();
    my $signature = $ctx->sign($data);
    confess "Unable to sign with $PQ_ALGORITHM{$type}: " . _pq_error()
        unless defined $signature;
    return $signature;
}

##
## _pq_verify($pkey, $type, $signature, $data, $context)
##
## Arguments:
##    $pkey:       Crypt::OpenSSL3::PKey public key
##    $type:       string key type named by the SignatureMethod
##    $signature:  string raw signature
##    $data:       string signed data
##    $context:    string context string or undef
##
## Returns: integer (1 True, 0 False) if signature is valid
##
sub _pq_verify {
    my $self = shift;
    my ($pkey, $type, $signature, $data, $context) = @_;

    # The key must be for the parameter set named by the SignatureMethod
    if (lc($pkey->get_type_name) ne $type) {
        print ("   key type " . $pkey->get_type_name . " does not match the SignatureMethod\n") if $DEBUG;
        return 0;
    }

    my $algorithm = _pq_signature_algorithm($type);
    my $ctx = Crypt::OpenSSL3::PKey::Context->new($pkey);
    my $valid = $ctx->verify_message_init($algorithm, _pq_context_params($context))
        && $ctx->verify($signature, $data);
    Crypt::OpenSSL3::clear_error();
    return $valid ? 1 : 0;
}

##
## _verify_signature_context($signature_node)
##
## Arguments:
##    $signature_node:    XML::LibXML::Node of the Signature
##
## Returns: string  the context string to verify with (possibly empty),
##          or undef when the signature must be treated as invalid
##
## Applies the SignatureContext rules of draft-eastlake-rfc9231bis:
## at most one element, at most 255 decoded octets, and a context
## specified by the application always takes precedence over, and must
## agree with, the one carried in the document.
##
sub _verify_signature_context {
    my $self = shift;
    my ($signature_node) = @_;

    my $nodes = $self->{parser}->findnodes(
        'dsig:SignedInfo/dsig:SignatureMethod/dsigmore26:SignatureContext',
        $signature_node);

    if ($nodes->size > 1) {
        print ("   more than one SignatureContext\n") if $DEBUG;
        return;
    }

    my $document_context;
    if ($nodes->size == 1) {
        $document_context = decode_base64(_trim($nodes->get_node(1)->textContent));
        if (length($document_context) > 255) {
            print ("   SignatureContext exceeds 255 octets\n") if $DEBUG;
            return;
        }
    }

    if (defined $self->{signature_context}) {
        my $application_context = $self->{signature_context};
        if (defined $document_context) {
            if ($document_context ne $application_context) {
                print ("   SignatureContext differs from the application context\n") if $DEBUG;
                return;
            }
        }
        elsif (length $application_context) {
            print ("   SignatureContext missing but the application context is non-empty\n") if $DEBUG;
            return;
        }
        return $application_context;
    }

    return defined $document_context ? $document_context : '';
}

##
## _verify_der_encoded_key($context,$canonical,$sig)
##
## Arguments:
##    $context:     XML::LibXML::Node of the DEREncodedKeyValue
##    $canonical:   string Canonical XML to verify
##    $sig:         string Base64 encode of the signature
##
## Returns: integer (1 True, 0 False) if signature is valid
##
## Verify an ML-DSA or SLH-DSA signature with the DER SubjectPublicKeyInfo
## carried in a dsig11:DEREncodedKeyValue
##
sub _verify_der_encoded_key {
    my $self = shift;
    my ($context, $canonical, $sig) = @_;

    die "XML::Sig - DEREncodedKeyValue is only supported with ML-DSA and SLH-DSA signatures\n"
        unless defined $self->{pq_alg};
    _assert_pq_installed($self->{pq_alg});

    my $der  = decode_base64(_trim($context->textContent));
    my $pkey = Crypt::OpenSSL3::PKey->decode_der_public_key($der);
    Crypt::OpenSSL3::clear_error();
    unless ($pkey) {
        print ("   unable to decode DEREncodedKeyValue\n") if $DEBUG;
        return 0;
    }

    return $self->_pq_verify($pkey, $self->{pq_alg}, decode_base64($sig),
        $canonical, $self->{pq_context});
}

##
## _load_pq_key($key_text, $type)
##
## Arguments:
##    $key_text:    string PKCS#8 private key as PEM
##    $type:        string key type (ml-dsa-65, ...)
##
## Returns: nothing
##
## Populate:
##   self->{KeyInfo}
##   self->{key_obj}
##   self->{key_type}
##
sub _load_pq_key {
    my $self = shift;
    my ($key_text, $type) = @_;

    _assert_pq_installed($type);

    my $pkey = Crypt::OpenSSL3::PKey->read_pem_private_key(_pq_bio($key_text))
        or confess "Unable to load $PQ_ALGORITHM{$type} key: " . _pq_error();

    $self->{ key_obj }  = $pkey;
    $self->{ key_type } = $type;

    # There is no KeyValue child for these keys: the public key is carried
    # as the DER SubjectPublicKeyInfo in dsig11:DEREncodedKeyValue
    my $der = encode_base64($pkey->encode_der_public_key, '');
    my $ns  = NS_DSIG11;
    $self->{KeyInfo} = qq{<dsig:KeyInfo><dsig11:DEREncodedKeyValue xmlns:dsig11="$ns">$der</dsig11:DEREncodedKeyValue></dsig:KeyInfo>};

    return;
}

##
## _load_dsa_key($key_text)
##
## Arguments:
##    $key_text:    string DSA Private Key as String
##
## Returns: nothing
##
## Populate:
##   self->{KeyInfo}
##   self->{key_obj}
##   self->{key_type}
##
sub _load_dsa_key {
    my $self = shift;
    my $key_text = shift;

    confess "Crypt::OpenSSL::DSA >= 0.20 needs to be installed so that we can handle DSA keys."
        if ! $self->check_dsa_version();

    my $dsa_key = Crypt::OpenSSL::DSA->read_priv_key_str( $key_text );

    if ( $dsa_key ) {
        $self->{ key_obj } = $dsa_key;
        my $g = encode_base64( $dsa_key->get_g(), '' );
        my $p = encode_base64( $dsa_key->get_p(), '' );
        my $q = encode_base64( $dsa_key->get_q(), '' );
        my $y = encode_base64( $dsa_key->get_pub_key(), '' );

        $self->{KeyInfo} = "<dsig:KeyInfo>
                             <dsig:KeyValue>
                              <dsig:DSAKeyValue>
                               <dsig:P>$p</dsig:P>
                               <dsig:Q>$q</dsig:Q>
                               <dsig:G>$g</dsig:G>
                               <dsig:Y>$y</dsig:Y>
                              </dsig:DSAKeyValue>
                             </dsig:KeyValue>
                            </dsig:KeyInfo>";
        $self->{key_type} = 'dsa';
    }
    else {
        confess "did not get a new Crypt::PK::RSA object";
    }
}

##
## _load_rsa_key($key_text)
##
## Arguments:
##    $key_text:    string RSA Private Key as String
##
## Returns: nothing
##
## Populate:
##   self->{KeyInfo}
##   self->{key_obj}
##   self->{key_type}
##
sub _load_rsa_key {
    my $self = shift;
    my ($key_text) = @_;

    eval {
        require Crypt::PK::RSA;
    };
    confess "Crypt::PK::RSA needs to be installed so that we can handle RSA keys." if $@;

    my $pk = Crypt::PK::RSA->new();
    my $rsaKey = $pk->import_key(\$key_text);

    if ( $rsaKey ) {
        $self->{ key_obj }  = $rsaKey;
        $self->{ key_type } = 'rsa';

        if (!$self->{ x509 }) {
            my $key_params = $rsaKey->key2hash;
            my $exp = encode_base64(pack("H*", $key_params->{e}), '');
            my $mod = encode_base64(pack("H*", $key_params->{N}), '');
            $self->{KeyInfo} = "<dsig:KeyInfo>
                                 <dsig:KeyValue>
                                  <dsig:RSAKeyValue>
                                   <dsig:Modulus>$mod</dsig:Modulus>
                                   <dsig:Exponent>$exp</dsig:Exponent>
                                  </dsig:RSAKeyValue>
                                 </dsig:KeyValue>
                                </dsig:KeyInfo>";
        }
    }
    else {
        confess "did not get a new Crypt::PK::RSA object";
    }
}

##
## _load_hmac_key_info()
##
## Arguments:
##    none
##
## Returns: nothing
##
## Populate:
##   self->{KeyInfo}
##
sub _load_hmac_key_info {
    my $self = shift;

    if (! defined $self->{ key_name }) {
        return;
    }

    $self->{KeyInfo} = qq{<dsig:KeyInfo><dsig:KeyName>$self->{key_name}</dsig:KeyName></dsig:KeyInfo>};
}

##
## _load_x509_key($key_text)
##
## Arguments:
##    $key_text:    string RSA Private Key as String
##
## Returns: nothing
##
## Populate:
##   self->{key_obj}
##   self->{key_type}
##
sub _load_x509_key {
    my $self = shift;
    my $key_text = shift;

    eval {
        require Crypt::OpenSSL::X509;
    };
    confess "Crypt::OpenSSL::X509 needs to be installed so that we
            can handle X509 Certificates." if $@;

    my $x509Key = Crypt::OpenSSL::X509->new_private_key( $key_text );

    if ( $x509Key ) {
        $x509Key->use_pkcs1_oaep_padding();
        $self->{ key_obj } = $x509Key;
        $self->{key_type} = 'x509';
    }
    else {
        confess "did not get a new Crypt::OpenSSL::X509 object";
    }
}

##
## _load_cert_file()
##
## Arguments: none
##
## Returns: nothing
##
## Read the file name from $self->{ cert } and
## Populate:
##   self->{key_obj}
##   $self->{KeyInfo}
##
sub _load_cert_file {
    my $self = shift;

    eval {
        require Crypt::OpenSSL::X509;
    };

    confess "Crypt::OpenSSL::X509 needs to be installed so that we can handle X509 certs." if $@;

    my $file = $self->{ cert };
    if ( open my $CERT, '<', "$file" ) {
        my $text = '';
        local $/ = undef;
        $text = <$CERT>;
        close $CERT;

        my $cert = Crypt::OpenSSL::X509->new_from_string($text);
        if ( $cert ) {
            $self->{ cert_obj } = $cert;
            my $cert_text = $cert->as_string;
            $cert_text =~ s/-----[^-]*-----//gm;
            $self->{KeyInfo} = "<dsig:KeyInfo><dsig:X509Data><dsig:X509Certificate>\n"._trim($cert_text)."\n</dsig:X509Certificate></dsig:X509Data></dsig:KeyInfo>";
        }
        else {
            confess "Could not load certificate from $file";
        }
    }
    else {
        confess "Could not find certificate file $file";
    }

    return;
}

##
## _load_cert_text()
##
## Arguments: none
##
## Returns: nothing
##
## Read the certificate from $self->{ cert_text } and
## Populate:
##   self->{key_obj}
##   $self->{KeyInfo}
##
sub _load_cert_text {
    my $self = shift;

    eval {
        require Crypt::OpenSSL::X509;
    };

    confess "Crypt::OpenSSL::X509 needs to be installed so that we can handle X509 certs." if $@;

    my $text = $self->{ cert_text };
    my $cert = Crypt::OpenSSL::X509->new_from_string($text);
    if ( $cert ) {
        $self->{ cert_obj } = $cert;
        my $cert_text = $cert->as_string;
        $cert_text =~ s/-----[^-]*-----//gm;
        $self->{KeyInfo} = "<dsig:KeyInfo><dsig:X509Data><dsig:X509Certificate>\n"._trim($cert_text)."\n</dsig:X509Certificate></dsig:X509Data></dsig:KeyInfo>";
    }
    else {
            confess "Could not load certificate from given text.";
    }

    return;
}

##
## _load_key($file)
##
## Arguments: $self->{ key }
##
## Returns: nothing
##
## Load the key and process it acording to its headers
##
sub _load_key {
    my $self = shift;
    my $file = $self->{ key };

    if ( open my $KEY, '<', "$file" ) {
        my $text = '';
        local $/ = undef;
        $text = <$KEY>;
        close $KEY;

        if ( $text =~ m/BEGIN ([DR]SA) PRIVATE KEY/ ) {
            my $key_used = $1;

            if ( $key_used eq 'RSA' ) {
                $self->_load_rsa_key( $text );
            }
            else {
                $self->_load_dsa_key( $text );
            }
        } elsif ( $text =~ m/BEGIN EC PRIVATE KEY/ ) {
            $self->_load_ecdsa_key( $text );
        } elsif ( $text =~ m/BEGIN PRIVATE KEY/ ) {
            # PKCS#8 is RSA unless it holds an ML-DSA or SLH-DSA key
            my $pq_type = _pq_key_type( $text );
            if ( defined $pq_type ) {
                $self->_load_pq_key( $text, $pq_type );
            }
            elsif ( _pq_available() ) {
                $self->_load_rsa_key( $text );
            }
            else {
                # Without Crypt::OpenSSL3 the key type cannot be sniffed,
                # so say why an ML-DSA or SLH-DSA key fails to load
                eval { $self->_load_rsa_key( $text ); 1 } or confess
                    "Could not load key $file as RSA: $@ If this is an ML-DSA or "
                    . "SLH-DSA key, Crypt::OpenSSL3 needs to be installed.";
            }
        } elsif ($text =~ m/BEGIN CERTIFICATE/) {
            $self->_load_x509_key( $text );
        }
        else {
            confess "Could not detect type of key $file.";
        }
    }
    else {
        confess "Could not load key $file: $!";
    }

    return;
}

##
## _signature_xml($signed_info,$signature_value)
##
## Arguments:
##   $signed_info:      string XML String Fragment
##   $signature_value   String Base64 Signature Value
##
## Returns: string      XML fragment
##
## Create a XML string of the Signature
##
sub _signature_xml {
    my $self = shift;
    my ($signed_info,$signature_value) = @_;

    return qq{<dsig:Signature xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
            $signed_info
            <dsig:SignatureValue>$signature_value</dsig:SignatureValue>
            $self->{KeyInfo}
        </dsig:Signature>};
}

##
## _signedinfo_xml($digest_xml)
##
## Arguments:
##   $digest_xml        string XML String Fragment
##
## Returns: string      XML fragment
##
## Create a XML string of the SignedInfo
##
sub _signedinfo_xml {
    my $self = shift;
    my ($digest_xml) = @_;

    my $algorithm;
    my $signature_method;
    if (! defined $self->{key_type} && defined $self->{ hmac_key } ) {
        $self->{key_type} = 'hmac';
    }

    if ( exists $PQ_ALGORITHM{ $self->{key_type} } ) {
        $algorithm = NS_DSIG_MORE_26 . $self->{key_type};
        # A non-empty context string is carried in SignatureContext so
        # that the signature is self-describing
        if ( defined $self->{ signature_context } && length $self->{ signature_context } ) {
            my $context = encode_base64( $self->{ signature_context }, '' );
            my $ns = NS_DSIG_MORE_26;
            $signature_method = qq{<dsig:SignatureMethod Algorithm="$algorithm"><dsigmore26:SignatureContext xmlns:dsigmore26="$ns">$context</dsigmore26:SignatureContext></dsig:SignatureMethod>};
        }
    }
    elsif ( $self->{ sig_hash } eq 'sha1' && $self->{key_type} ne 'ecdsa' ) {
        $algorithm = "http://www.w3.org/2000/09/xmldsig#$self->{key_type}-$self->{ sig_hash }";
    }
    elsif ( $self->{key_type} eq 'ecdsa' ) {
        if ( $self->{ sig_hash } eq 'ripemd160' || $self->{ sig_hash } eq  'whirlpool' ) {
            $algorithm = "http://www.w3.org/2007/05/xmldsig-more#$self->{key_type}-$self->{ sig_hash }";
        }
        else {
            $algorithm = "http://www.w3.org/2001/04/xmldsig-more#$self->{key_type}-$self->{ sig_hash }";
        }
    }
    elsif ( $self->{ key_type } eq 'dsa' && $self->{ sig_hash } eq 'sha256') {
        $algorithm = "http://www.w3.org/2009/xmldsig11#$self->{key_type}-$self->{ sig_hash }";
    }
    else {
        $algorithm = "http://www.w3.org/2001/04/xmldsig-more#$self->{key_type}-$self->{ sig_hash }";
    }

    $signature_method = qq{<dsig:SignatureMethod Algorithm="$algorithm" />}
        unless defined $signature_method;

    #return qq{<dsig:SignedInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
    return qq{<dsig:SignedInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
                <dsig:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
                $signature_method
                $digest_xml
            </dsig:SignedInfo>};
}

##
## _reference_xml($id)
##
## Arguments:
##   $id        string XML ID related to the URI
##   $digest    string Base64 encoded digest
##
## Returns: string      XML fragment
##
## Create a XML string of the Reference
##
sub _reference_xml {
    my $self = shift;
    my $id = shift;
    my ($digest) = @_;

    my $algorithm;
    if ( $self->{ digest_hash } eq 'sha1') {
        $algorithm = "http://www.w3.org/2000/09/xmldsig#$self->{ digest_hash }";
    }
    elsif (($self->{ digest_hash } eq 'sha224') || ($self->{ digest_hash } eq 'sha384')) {
        $algorithm = "http://www.w3.org/2001/04/xmldsig-more#$self->{ digest_hash }";
    }
    else {
        $algorithm = "http://www.w3.org/2001/04/xmlenc#$self->{ digest_hash }";
    }

    return qq{<dsig:Reference URI="#$id">
                        <dsig:Transforms>
                            <dsig:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
                            <dsig:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                        </dsig:Transforms>
                        <dsig:DigestMethod Algorithm="$algorithm" />
                        <dsig:DigestValue>$digest</dsig:DigestValue>
                    </dsig:Reference>};
}


##
## _canonicalize_xml($xml, $context)
##
## Arguments:
##    $xml:     string XML NodeSet
##    $context: string XML Context
##
## Returns: string  Canonical XML
##
## Canonicalizes xml based on the CanonicalizationMethod
## from the SignedInfo.
##
sub _canonicalize_xml {
    my $self = shift;
    my ($xml, $context) = @_;

    print ("_canonicalize_xml:\n") if $DEBUG;
    my $canon_method = $self->{ parser }->findnodes(
                'dsig:SignedInfo/dsig:CanonicalizationMethod', $context
    );

    foreach my $node ($canon_method->get_nodelist) {
        my $alg = $node->getAttribute('Algorithm');

        print ("    Canon Method: $alg\n") if $DEBUG;
        if ($alg eq TRANSFORM_C14N) {
           print ("        toStringC14N\n") if $DEBUG;
           $xml = $xml->toStringC14N();
        }
        elsif ($alg eq TRANSFORM_C14N_COMMENTS) {
            print ("        toStringC14N_Comments\n") if $DEBUG;
            $xml = $xml->toStringC14N(1);
        }
        elsif ($alg eq TRANSFORM_C14N_V1_1) {
           print ("        toStringC14N_v1_1\n") if $DEBUG;
           $xml = $xml->toStringC14N_v1_1();
        }
        elsif ($alg eq TRANSFORM_C14N_V1_1_COMMENTS) {
            print ("        toStringC14N_v1_1_Comments\n") if $DEBUG;
            $xml = $xml->toStringC14N_v1_1(1);
        }
        elsif ($alg eq TRANSFORM_EXC_C14N) {
            print ("        toStringEC14N\n") if $DEBUG;
            $xml = $xml->toStringEC14N();
        }
        elsif ($alg eq TRANSFORM_EXC_C14N_COMMENTS) {
            print ("        toStringEC14N_Comments\n") if $DEBUG;
            $xml = $xml->toStringEC14N(1);
        }
        else {
            die "Unsupported transform: $alg";
        }
    }
    return $xml;
}

##
## _calc_dsa_signature($signed_info_canon)
##
## Arguments:
##    $canonical:     string Canonical XML
##
## Returns: string  Signature
##
## Calculates signature based on the method and hash
##
sub _calc_dsa_signature {
    my $self                = shift;
    my $signed_info_canon   = shift;

    print ("    Signing SignedInfo using DSA key type\n") if $DEBUG;
    $self->{sig_method} = _hash_function($self->{ sig_hash });

    # DSA 1024-bit only permits the signing of 20 bytes or less, hence the sha1
    # DSA 2048-bit only permits the signing sha256
    my $bin_signature = $self->{key_obj}->do_sign(
        $self->{ sig_method }(encode_utf8($signed_info_canon)) );

    # https://www.w3.org/TR/2002/REC-xmldsig-core-20020212/#sec-SignatureAlg
    # The output of the DSA algorithm consists of a pair of integers
    # The signature value consists of the base64 encoding of the
    # concatenation of r and s in that order ($r . $s)
    my $r = $bin_signature->get_r;
    my $s = $bin_signature->get_s;

    my $sig_size = ($self->{key_obj}->get_sig_size - 8) * 8;
    my $rs = _zero_fill_buffer($sig_size);
    _concat_dsa_sig_r_s(\$rs, $r, $s, $sig_size);

    return $rs;

}

##
## _calc_ecdsa_signature($signed_info_canon)
##
## Arguments:
##    $canonical:     string Canonical XML
##
## Returns: string  Signature
##
## Calculates signature based on the method and hash
##
sub _calc_ecdsa_signature {
    my $self                = shift;
    my $signed_info_canon   = shift;

    print ("    Signing SignedInfo using ECDSA key type\n") if $DEBUG;

    my $bin_signature = $self->{key_obj}->sign_message_rfc7518(
        encode_utf8($signed_info_canon), uc($self->{sig_hash})
    );
    # The output of the ECDSA algorithm consists of a pair of integers
    # The signature value consists of the base64 encoding of the
    # concatenation of r and s in that order ($r . $s).  In this
    # case sign_message_rfc7518 produces that
    return $bin_signature;
}

##
## _calc_pq_signature($signed_info_canon)
##
## Arguments:
##    $canonical:     string Canonical XML
##
## Returns: string  Signature
##
## Calculates an ML-DSA or SLH-DSA signature: the raw signature of the
## whole canonical SignedInfo, with the context string if one was given
##
sub _calc_pq_signature {
    my $self                = shift;
    my $signed_info_canon   = shift;

    print ("    Signing SignedInfo using $self->{key_type} key type\n") if $DEBUG;

    return $self->_pq_sign($self->{key_obj}, $self->{key_type},
        encode_utf8($signed_info_canon), $self->{signature_context});
}

##
## _calc_rsa_signature($signed_info_canon)
##
## Arguments:
##    $canonical:     string Canonical XML
##
## Returns: string  Signature
##
## Calculates signature based on the method and hash
##
sub _calc_rsa_signature {
    my $self                = shift;
    my $signed_info_canon   = shift;

    print ("    Signing SignedInfo using RSA key type\n") if $DEBUG;
    my $bin_signature = $self->{key_obj}->sign_message(
        encode_utf8($signed_info_canon), $self->{sig_hash}, 'v1.5' );

    return $bin_signature;
}

##
## _calc_hmac_signature($signed_info_canon)
##
## Arguments:
##    $signed_info_canon:     string Canonical XML
##
## Returns: string  Signature
##
## Calculates signature based on the method and hash
##
sub _calc_hmac_signature {
    my $self                = shift;
    my $signed_info_canon   = shift;

    use Crypt::Mac::HMAC qw( hmac );
    my $bin_signature;
    print ("    Signing SignedInfo using hmac-", $self->{ sig_hash }, "\n") if $DEBUG;
    my $hash = defined $self->{ sig_hash } ? $self->{ sig_hash } : '';
    if (exists $HMAC_FUNCTION{$hash}) {
        $bin_signature = $HMAC_FUNCTION{$hash}->(
                            encode_utf8($signed_info_canon),
                            decode_base64( $self->{ hmac_key } )
                        );
    }
    elsif ( $hash eq 'ripemd160' ) {
        $bin_signature = hmac('RIPEMD160', decode_base64( $self->{ hmac_key } ), $signed_info_canon );
    }
    else {
        die("XML::Sig - unsupported hash algorithm\n");
    }

    return $bin_signature;
}

##
## _load_xml($xml)
##
## Arguments:
##    $xml:     string XML
##    $func:    string name of calling function
##
## Returns: string  Signature
##
## Load the XML using XML::LibXML::parser()
##
sub _load_xml {
    my $self    = shift;
    my $xml     = shift;

    my ($package, $filename, $line) = caller;
    my $dom = try
    {
        XML::LibXML->load_xml( string => $xml );
    } catch {
        croak 'XML::Sig: line ' , $line , ' unable to parse xml with XML::LibXML';
    };
    return $dom;
}
1;
__END__

}

=head1 ID VALIDATION

The ID in a document must match the criteria set out below.  It is a subset of
the allowed format in the specification: L<https://www.w3.org/TR/REC-xml/#NT-Name>

=head2 Permitted Starting character

An ID can start with characters in this range only:

Character class for NCNameStartChar (XML 1.0 Fifth Edition):

=over 

    A-Z_a-z          ASCII letters and underscore
    \xC0-\xD6        Latin-1 supplement: À to Ö
    \xD8-\xF6        Latin-1 supplement: Ø to ö
    \xF8-\x{2FF}     Latin Extended A/B, IPA, spacing modifiers
    \x{370}-\x{37D}  Greek and Coptic
    \x{37F}-\x{1FFF} Greek through Greek Extended
    \x{2070}-\x{218F} Superscripts, currency, letterlike symbols
    \x{2C00}-\x{2FEF} Glagolitic, Coptic, Georgian, Tifinagh
    \x{3001}-\x{D7FF} CJK punctuation through Hangul syllables
    \x{F900}-\x{FDCF} CJK compatibility, Arabic presentation A
    \x{FDF0}-\x{FFFD} Arabic presentation B, halfwidth/fullwidth

=back

=head2 Permitted Remaining characters

The rest of the ID can include all of the charaters that match the
NCNameStartChar and any character that matches the following:

Extras (NameChar-only):

=over

    -                  hyphen
    .                  period
    0-9                ASCII digits
    \xB7               middle dot (·)
    \x{0300}-\x{036F}  combining diacritical marks
    \x{203F}-\x{2040}  undertie (‿) and character tie (⁀)

=back

=head1 ABOUT DIGITAL SIGNATURES

Just as one might want to send an email message that is cryptographically signed
in order to give the recipient the means to independently verify who sent the email,
one might also want to sign an XML document. This is especially true in the
scenario where an XML document is received in an otherwise unauthenticated
context, e.g. SAML.

However XML provides a challenge that email does not. In XML, two documents can be
byte-wise inequivalent, and semanticaly equivalent at the same time. For example:

    <?xml version="1.0"?>
    <foo>
      <bar />
    </foo>

    And:

    <?xml version="1.0"?>
    <foo>
      <bar></bar>
    </foo>

Each of these document express the same thing, or in other words they "mean"
the same thing. However if you were to strictly sign the raw text of these
documents, they would each produce different signatures.

XML Signatures on the other hand will produce the same signature for each of
the documents above. Therefore an XML document can be written and rewritten by
different parties and still be able to have someone at the end of the line
verify a signature the document may contain.

There is a specially subscribed methodology for how this process should be
executed and involves transforming the XML into its canonical form so a
signature can be reliably inserted or extracted for verification. This
module implements that process.

=head2 EXAMPLE SIGNATURE

Below is a sample XML signature to give you some sense of what they look like.
First let's look at the original XML document, prior to being signed:

  <?xml version="1.0"?>
  <foo ID="abc">
    <bar>123</bar>
  </foo>

Now, let's insert a signature:

  <?xml version="1.0"?>
  <foo ID="abc">
    <bar>123</bar>
    <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
      <SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
        <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments" />
        <SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1" />
        <Reference URI="#abc">
          <Transforms>
            <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
          </Transforms>
          <DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1" />
          <DigestValue>9kpmrvv3peVJpNSTRycrV+jeHVY=</DigestValue>
        </Reference>
      </SignedInfo>
      <SignatureValue>
        HXUBnMgPJf//j4ihaWnaylNwAR5AzDFY83HljFIlLmTqX1w1C72ZTuRObvYve8TNEbVsQlTQkj4R
        hiY0pgIMQUb75GLYFtc+f0YmBZf5rCWY3NWzo432D3ogAvpEzYXEQPmicWe2QozQhybaz9/wrYki
        XiXY+57fqCkf7aT8Bb6G+fn7Aj8gnZFLkmKxwCdyGsIZOIZdQ8MWpeQrifxBR0d8W1Zm6ix21WNv
        ONt575h7VxLKw8BDhNPS0p8CS3hOnSk29stpiDMCHFPxAwrbKVL1kGDLaLZn1q8nNRmH8oFxG15l
        UmS3JXDZAss8gZhU7g9T4XllCqjrAvzPLOFdeQ==
      </SignatureValue>
      <KeyInfo>
        <KeyValue>
          <RSAKeyValue>
            <Modulus>
              1b+m37u3Xyawh2ArV8txLei251p03CXbkVuWaJu9C8eHy1pu87bcthi+T5WdlCPKD7KGtkKn9vq
              i4BJBZcG/Y10e8KWVlXDLg9gibN5hb0Agae3i1cCJTqqnQ0Ka8w1XABtbxTimS1B0aO1zYW6d+U
              Yl0xIeAOPsGMfWeu1NgLChZQton1/NrJsKwzMaQy1VI8m4gUleit9Z8mbz9bNMshdgYEZ9oC4bH
              n/SnA4FvQl1fjWyTpzL/aWF/bEzS6Qd8IBk7yhcWRJAGdXTWtwiX4mXb4h/2sdrSNvyOsd/shCf
              OSMsf0TX+OdlbH079AsxOwoUjlzjuKdCiFPdU6yAJw==
            </Modulus>
            <Exponent>Iw==</Exponent>
          </RSAKeyValue>
        </KeyValue>
      </KeyInfo>
    </Signature>
  </foo>

=head1 SEE ALSO

L<http://www.w3.org/TR/xmldsig-core/>

=head1 VERSION CONTROL

L<https://github.com/perl-net-saml2/perl-XML-Sig>

=head1 AUTHORS and CREDITS

Author: Byrne Reese <byrne@majordojo.com>

Thanks to Manni Heumann who wrote Google::SAML::Response from
which this module borrows heavily in order to create digital
signatures.

Net::SAML2 embedded version amended by Chris Andrews <chris@nodnol.org>.

Maintainer: Timothy Legge <timlegge@gmail.com>

=cut

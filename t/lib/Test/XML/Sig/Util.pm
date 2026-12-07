package Test::XML::Sig::Util;
use warnings;
use strict;

# ABSTRACT: Utils for testsuite of XML::Sig

require Exporter;
our @ISA    = qw(Exporter);
our @EXPORT = qw(
    get_xmlsec_features
    get_openssl_features
    get_tmp_file
    slurp_file
    test_xmlsec1_ok
    xmlsec1_sign
    xmlsec1_verify
    test_dsa_ok
 );

our @EXPORT_OK;

our %EXPORT_TAGS = (
    all => [@EXPORT, @EXPORT_OK],
);

use File::Which;
use File::Temp;
use Crypt::OpenSSL::Guess;
require Test::More;


sub get_tmp_file {
    return File::Temp->new(DIR => 't');
}

sub slurp_file {
    my $name = shift;
    open (my $fh, '<', $name) or die "Unable to open $name";
    local $/ = undef;
    return <$fh>;
}

sub test_xmlsec1_ok {
    my $test = shift;
    my $contents = shift;

    my $fh = get_tmp_file;
    print $fh $contents;
    close $fh;

    my $xml_sec_args = join(" ", @_);

    my $filename = $fh->filename;

    my $response = `xmlsec1 $xml_sec_args $filename 2>&1`;
    my $ok = Test::More::like($response, qr/OK/, $test);

    if (!$ok) {
        Test::More::diag("calling xmlsec1 $xml_sec_args $filename failed");
        Test::More::diag($contents);
        Test::More::BAIL_OUT($test);
    }
}

#########################################################################
# xmlsec1_sign
#
# Parameters:   $contents  XML containing a Signature template
#               @args      further xmlsec1 arguments (keys, --id-attr:ID)
#
# Signs the template with xmlsec1 and returns the signed XML, or undef
# (with a diag of the xmlsec1 output) when signing fails
##########################################################################
sub xmlsec1_sign {
    my $contents = shift;

    my $fh = get_tmp_file;
    print $fh $contents;
    close $fh;

    my $out = get_tmp_file;
    close $out;

    my $xml_sec_args = join(" ", @_);
    my $response = `xmlsec1 --sign $xml_sec_args --output @{[ $out->filename ]} @{[ $fh->filename ]} 2>&1`;
    if ($? != 0) {
        Test::More::diag("calling xmlsec1 --sign $xml_sec_args failed:\n$response");
        return;
    }

    return slurp_file($out->filename);
}

#########################################################################
# xmlsec1_verify
#
# Parameters:   $contents  signed XML
#               @args      xmlsec1 arguments including --verify, as for
#                          test_xmlsec1_ok
#
# Returns 1 when xmlsec1 verifies the XML and 0 when it does not.
# Unlike test_xmlsec1_ok this does not assert, so it can be used for
# signatures that must fail.
##########################################################################
sub xmlsec1_verify {
    my $contents = shift;

    my $fh = get_tmp_file;
    print $fh $contents;
    close $fh;

    my $xml_sec_args = join(" ", @_);
    my $response = `xmlsec1 $xml_sec_args @{[ $fh->filename ]} 2>&1`;

    return ($? == 0 && $response =~ /Verification status: OK/) ? 1 : 0;
}

sub test_dsa_ok {
    return XML::Sig::check_dsa_version();
}
#########################################################################
# get_xmlsec_features
#
# Parameter:    none
#
# Returns a hash of the major, minor and letter version of xmlsec
# it also sets features to true or false depending if it is supported
# in the version that is installed
#
# Response: hash
#
#       %features = (
#                   installed   => 1,
#                   major       => '1',
#                   minor       => '3',
#                   patch       => '0',
#                   ripemd160   => 0,
#       );
##########################################################################
sub get_xmlsec_features {
    return unless which('xmlsec1');

    my ($cmd, $ver, $engine) = split / /, (`xmlsec1 --version`);
    my ($major, $minor, $patch) = split /\./, $ver;

    my $transforms = `xmlsec1 --list-transforms`;
    my $sha1_support = 0;
    $sha1_support = 1 if ($transforms =~ /\bsha1\b/mg);
    # ML-DSA and SLH-DSA (xmlsec 1.3.10 or later built against OpenSSL 3.5)
    my $ml_dsa  = ($transforms =~ /"ml-dsa-65"/) ? 1 : 0;
    my $slh_dsa = ($transforms =~ /"slh-dsa-sha2-128s"/) ? 1 : 0;

    my %xmlsec = (
                    installed   => 1,
                    major       => $major,
                    minor       => $minor,
                    patch       => $patch,
                    version     => $ver,
                    ripemd160   => ($major >= 1 and $minor >= 3 and $patch < 7) ? 1 : 0,
                    aes_gcm     => ($major <= 1 and $minor <= 2 and $patch <= 27) ? 0 : 1,
                    lax_key_search => ($major >= 1 and $minor >= 3) ? 1 : 0,
                    sha1_support => $sha1_support,
                    dsakeyvalue => 0,
                    ml_dsa      => $ml_dsa,
                    slh_dsa     => $slh_dsa,
                );
    return \%xmlsec;
}

#########################################################################
# get_openssl_features
#
# Parameter:    none
#
# Returns a hash of the major, minor and letter version of openssl
# it also sets features to true or false depending if it is supported
# in the version that is installed
#
# Response: hash
#
#       %features = (
#                   major       => '3.0',
#                   minor       => '0',
#                   letter      => '',
#                   ripemd160   => 0,
#       );
##########################################################################
sub get_openssl_features {
    my ($major, $minor, $letter) = Crypt::OpenSSL::Guess->openssl_version();

    my %openssl = (
                    major       => $major,
                    minor       => $minor,
                    letter      => (defined $letter) ? $letter : '',
                    ripemd160   => ($major eq '3.0' and ($minor >= 0) and ($minor <= 7)) ? 0 : 1,
                );
    return \%openssl;
}

1;

__END__

=head1 DESCRIPTION

=head1 SYNOPSIS

    use Test::XML::Sig;

    my $features = get_xmlsec_features();
    my $features = get_openssl_features();
    # go from here

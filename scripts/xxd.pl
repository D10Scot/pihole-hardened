#!/usr/bin/perl
# Minimal xxd stand-in for the FTL build stage (STANDARD 6.1: the DHI apk index ships neither xxd nor vim).
# Supports exactly the invocations FTL's CMake files use, and fails closed on anything else:
#   xxd -i                       < file   hex array body only
#   xxd -iC -n NAME -            < file   "unsigned char NAME[] = {...};" + "unsigned int NAME_len = N;"
#   xxd -r -p                    < hex    plain hex dump back to bytes
# Output layout matches vim's xxd 9.x byte for byte (checked against it in tests/xxd-compat.sh).
use strict;
use warnings;

my @a = @ARGV;
my ($mode, $name);
while (@a) {
    my $o = shift @a;
    if    ($o eq '-i' || $o eq '-iC' || $o eq '-Ci') { $mode = 'i'; }
    elsif ($o eq '-r') { $mode = ($mode // '') eq 'p' ? 'rp' : 'r'; }
    elsif ($o eq '-p') { $mode = ($mode // '') eq 'r' ? 'rp' : 'p'; }
    elsif ($o eq '-n') { $name = shift @a; die "xxd.pl: -n needs a name\n" unless defined $name; }
    elsif ($o eq '-')  { }
    else { die "xxd.pl: unsupported argument '$o'\n"; }
}
die "xxd.pl: unsupported mode\n" unless defined $mode && ($mode eq 'i' || $mode eq 'rp');
binmode STDIN;
binmode STDOUT;
local $/;
my $in = <STDIN>;
$in = '' unless defined $in;

if ($mode eq 'rp') {
    $in =~ s/\s+//g;
    die "xxd.pl: invalid plain hex input\n" unless $in =~ /\A(?:[0-9a-fA-F]{2})*\z/;
    print pack('H*', $in);
    exit 0;
}

my $len = length $in;
my @b = unpack('C*', $in);
my $out = '';
if (defined $name) {
    (my $id = $name) =~ s/[^A-Za-z0-9]/_/g;
    $id = "__$id" if $id =~ /\A[0-9]/;
    $out .= "unsigned char $id\[] = {\n";
}
for (my $i = 0; $i < $len; $i += 12) {
    my $end = $i + 11 < $len - 1 ? $i + 11 : $len - 1;
    $out .= '  ' . join(', ', map { sprintf '0x%02x', $_ } @b[$i .. $end]);
    $out .= ',' if $end < $len - 1;
    $out .= "\n";
}
if (defined $name) {
    (my $id = $name) =~ s/[^A-Za-z0-9]/_/g;
    $id = "__$id" if $id =~ /\A[0-9]/;
    $out .= "};\nunsigned int ${id}_len = $len;\n";
}
print $out;

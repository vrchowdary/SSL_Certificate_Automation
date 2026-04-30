#!/bin/tcsh -f
#
# Discovers sap<SID>.discovery.com.* certificate files in a directory, prepares
# Intermediate.cer, Root.cer, chain.cer, key PEM, leaf cert, then runs openssl
# pkcs12 and sapgenpse import_p12.
#
# Usage:
#   tcsh process_sap_discovery_ssl.csh [WORK_DIR]
#   ./process_sap_discovery_ssl.csh [WORK_DIR]    # after chmod +x
#
# Environment (optional overrides):
#   SECUDIR   If unset, defaults to /sharevol/Chowdary/SSL_Test
#
# PKCS#12 / PSE passwords — read from text file (recommended). sapgenpse has no "-z file:..."
# option; the script reads line 1 = PKCS#12 password (-z), line 2 = PSE PIN (-x).
# Override path with env SAPSSL_PASSFILE (default shown below).
#
# openssl uses -passout file:PASSFILE to encrypt sap<SID>.p12; sapgenpse reads the same passphrase(s) via -z/-x.
#
# Expected inputs (SID = 3-4 alphanumeric, same SID for all names):
#   sapSID.discovery.com.cainter
#   sapSID.discovery.com.caroot
#   sapSID.discovery.com.key
#   sapSID.discovery.com.X509Cert
#   sapSID.discovery.com.PKCS7Cert
#

if ( $#argv < 1 ) then
    set WORKDIR = "."
else
    set WORKDIR = "$argv[1]"
endif

if ( ! $?SECUDIR ) then
    setenv SECUDIR /sharevol/Chowdary/SSL_Test
endif

if ( ! $?SAPSSL_PASSFILE ) then
    setenv SAPSSL_PASSFILE /sharevol/Chowdary/SSL_Test/pass.txt
endif

cd "$WORKDIR"
if ( $status != 0 ) then
    echo "error: cannot cd to $WORKDIR" >&2
    exit 1
endif
echo "Working directory: `pwd`"

# Use sh for glob + ls: inside tcsh backticks, "2>/dev/null" is NOT applied to ls and "2" is passed to ls.
set _list = /tmp/sapssl_list.$$
/bin/sh -c 'ls sap*.discovery.com.cainter 2>/dev/null' >! $_list
if ( ! -s $_list ) then
    echo "error: no file matching sap*.discovery.com.cainter under `pwd`" >&2
    /bin/rm -f $_list
    exit 1
endif
set matches = (`/bin/cat $_list`)
/bin/rm -f $_list

if ( $#matches > 1 ) then
    echo "error: multiple sap*.discovery.com.cainter files found; keep one SID set per directory:" >&2
    foreach m ( $matches )
        echo "  $m" >&2
    end
    exit 1
endif

set cainter_file = "$matches[1]"
set stem = "$cainter_file:r"

echo "$stem" | grep -Eq '^sap[a-zA-Z0-9]{3,4}\.discovery\.com$'
if ( $status != 0 ) then
    echo "error: cannot parse SID from filename: $cainter_file (expect sap<SID>.discovery.com.cainter, SID 3-4 alnum)" >&2
    exit 1
endif

set SID = `echo "$stem" | sed 's/^sap//' | sed 's/\.discovery\.com$//'`
set PREFIX = "sap${SID}.discovery.com"

foreach f ( ${PREFIX}.cainter ${PREFIX}.caroot ${PREFIX}.key ${PREFIX}.X509Cert ${PREFIX}.PKCS7Cert )
    if ( ! -f "$f" ) then
        echo "error: missing required file: $f" >&2
        exit 1
    endif
end

echo "Using SID=$SID, prefix=$PREFIX in `pwd`"

cp -f "${PREFIX}.cainter" Intermediate.cer
cp -f "${PREFIX}.caroot" Root.cer
cp -f "${PREFIX}.key" sap${SID}-key.pem
cp -f "${PREFIX}.X509Cert" ${PREFIX}.cer

cat Intermediate.cer Root.cer > chain.cer

set p12_out = sap${SID}.p12

# Password file: lines from $SAPSSL_PASSFILE (chmod 600). Line 1 = -z PKCS#12, line 2 = -x PSE (else same as line 1).
if ( ! -r "$SAPSSL_PASSFILE" ) then
    echo "error: password file missing or unreadable (set SAPSSL_PASSFILE or create): $SAPSSL_PASSFILE" >&2
    exit 1
endif
unset p12tmpfile
set zp = `sed -n '1p' "$SAPSSL_PASSFILE" | tr -d '\r'`
set xp = `sed -n '2p' "$SAPSSL_PASSFILE" | tr -d '\r'`
if ( "$xp" == "" ) set xp = "$zp"

# openssl wants -passout (not -password) for encrypting the output .p12; file: avoids putting the secret on the command line for openssl only.
sed -n '1p' "$SAPSSL_PASSFILE" | tr -d '\r' >! /tmp/sapssl_p12pass.$$
set p12tmpfile = /tmp/sapssl_p12pass.$$
chmod 600 $p12tmpfile
set passoutspec = "file:$p12tmpfile"

echo "Running openssl pkcs12 -export (encrypting PKCS#12 using first line of $SAPSSL_PASSFILE)..."
openssl pkcs12 -export -chain -CAfile chain.cer \
    -in ${PREFIX}.cer \
    -inkey sap${SID}-key.pem \
    -out $p12_out \
    -passout "$passoutspec"

if ( $status != 0 ) then
    if ( $?p12tmpfile ) /bin/rm -f $p12tmpfile
    exit 1
endif
if ( $?p12tmpfile ) /bin/rm -f $p12tmpfile

echo "SECUDIR=$SECUDIR"
echo "Running sapgenpse import_p12 (PINs supplied from \$SAPSSL_PASSFILE, not from literals on -z/-x)..."
sapgenpse import_p12 -p SAPSSLS.pse -x "$xp" -z "$zp" $p12_out
if ( $status != 0 ) then
    exit 1
endif

echo "Done. Created: Intermediate.cer Root.cer chain.cer sap${SID}-key.pem ${PREFIX}.cer $p12_out"
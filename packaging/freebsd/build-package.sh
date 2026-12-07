#!/bin/sh

ABI=$(pkg config ABI)
VERSION=0.1.0

sed \
    -e "s/@VERSION@/${VERSION}/g" \
    -e "s/@ABI@/${ABI}/g" \
    meta.in/+MANIFEST.in \
    > meta/+MANIFEST

pkg create \
    -m meta \
    -p pkg-plist \
    -r fs \
    -o .

#!/bin/sh

ABI=$(pkg config ABI)

sed \
    -e "s/@ABI@/${ABI}/g" \
    meta.in/+MANIFEST.in \
    > meta/+MANIFEST

pkg create \
    -m meta \
    -p pkg-plist \
    -r fs \
    -o .

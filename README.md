# longsocks

Longsocks is a [SOCKS5](https://www.rfc-editor.org/info/rfc1928/)
reverse proxy that provides access to private machines through
long-lived outbound tunnels.

<p align="center">
  <img src="longsocks.png" width="320">
</p>

``` text
                 ┌──────────────────────────┐
                 │        longsocksd        │
                 │                          │
 SSH ──SOCKS5──► │   SOCKS listener :1080   │
 HTTPS           │            │             │
                 │            ▼             │           ┌──────────┐
                 │    connection manager  ◄─┼──control──│  diald   │
                 │       │    │    │        │           │          │
                 │       │    │    └────────┼───────────┼──proxy───┼──► :22
                 │       │    │             │           │          │
                 │       │    └─────────────┼───────────┼──proxy───┼──► :22
                 │       │                  │           │          │
                 │       └──────────────────┼───────────┼──proxy───┼──► :443
                 │                          │           │          │
 longsocks       │   /tmp/longsocks.sock    │           └──────────┘
     │           └──────────────────────────┘
     │                        ▲
     │                        │
     └──────────ipc───────────┘
```

**longsocksd**
The server-side relay and SOCKS5 proxy.

**diald**
The daemon running on target machines that establishes outbound
tunnels.

**longsocks**
The proxy client command.

## Setup

Run `longsocksd` on an Internet-reachable server. This is the
rendezvous server that connects clients with the servers.

``` shell
/usr/local/sbin/longsocksd
```

The rendezvous server also has the `longsocks` command that can be
used to control the `longsocksd` and register new clients.

Install and run `diald` on each target server.

``` shell
/usr/local/sbin/diald
```

## Registering a Server

New hosts are first registered at the rendezvous server with the
`longsocks` command:

``` shell
longsocks -d host-init test.lab.ephemelier.com

Save this configuration file to host at /usr/local/etc/longsocksd/diald.toml:

----------------------------------------------------------------------
# Diald config for [test.lab.ephemelier.com]

[longsocksd]

hostname = "localhost"
port = 8103

[diald]

ca = """
-----BEGIN CERTIFICATE-----
MIICFjCCAb2gAwIBAgIIcprOWLlLaggwCgYIKoZIzj0EAwQwNjELMAkGA1UEBhMC
RkkxEzARBgNVBAoTCkVwaGVtZWxpZXIxEjAQBgNVBAMTCUxvbmdzb2NrczAeFw0y
NjA5MTgwNDQ4MjBaFw00NjA5MTMwNDQ4MjBaMDYxCzAJBgNVBAYTAkZJMRMwEQYD
VQQKEwpFcGhlbWVsaWVyMRIwEAYDVQQDEwlMb25nc29ja3MwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAR0zQOHrGmJ86IbaN/X7a36gJv5MXp0yWCSh5dbJI6NfaxR
wCZI60ah3E1kx3CHrb9wFEIIJY0jagYeWEMlJIe1o4G0MIGxMA4GA1UdDwEB/wQE
AwIBhjAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwEgYDVR0TAQH/BAgw
BgEB/wIBADAdBgNVHQ4EFgQUTaDJN6rbYzTOp7hVVFe7nX6m7qgwTQYDVR0RBEYw
RIIJbG9jYWxob3N0gglsb2NhbGhvc3SCCyoubG9jYWxob3N0ggcqLmxvY2FshwR/
AAABhxAAAAAAAAAAAAAAAAAAAAABMAoGCCqGSM49BAMEA0cAMEQCIGgyyC1qOWKe
REi4sv2JaAhI43QAfRt3+gsyYIyWse/MAiBCvnNpdbWCZwKFiz0TWksk4F7Xv79m
cv+3LD6s8Ppaig==
-----END CERTIFICATE-----
"""

certificate_file = "/usr/local/etc/longsocks.d/diald.crt"
private_key_file = "/usr/local/etc/longsocks.d/diald.key"
----------------------------------------------------------------------

Run this command at host to init diald:

----------------------------------------------------------------------
diald init 91EE56B7-9EFF-4EC5-AD33-EA61E9339095
----------------------------------------------------------------------
```

## HTTP UI

### User management

User management commands:

 - `user-init` _displayname_ : create a pending user and issue the
   first passkey enrollment URL.
 - `user-list` : list users, status, registration date and number of
   credentials.
 - `user-disable` _userID_ : disable authentication and invalidate all
   active sessions.
 - `user-enable` _userID_ : re-enable the account without changing its
   credentials.
 - `user-credential-revoke` _userID_ _credentialID_ : revoke one
   passkey and invalidate sessions authenticated with it.
 - `user-credential-init` _userID_ : issue a one-time enrollment URL
   for an additional passkey belonging to an existing user.

# Build

Building Linux packages and preparing FreeBSD packaging assets.

``` shell
make
```

This create the Linux packages:
 - `dist/linux-amd64/diald_version_amd64.deb`
 - `dist/linux-amd64/longsocksd_version_amd64.deb`

and the FreeBSD packaging assets:
 - `dist/freebsd-riscv64/stage.tar.gz`

# FreeBSD Packaging

## Package Layout

| Item                      | Installation path         |
|:--------------------------|:--------------------------|
| Binary                    | /usr/local/sbin/diald     |
| rc.d service              | /usr/local/etc/rc.d/diald |
| Configuration             | /usr/local/etc/longsocks  |
| Persistent identity/state | /var/db/longsocks         |
| PID directory             | /var/run/diald            |

```
packaging/
└── freebsd/
    ├── build-package.sh
    ├── diald.rc
    ├── pkg-plist
    └── meta/
        ├── +MANIFEST
        └── pkg-post-install
```

## Creating the Package on FreeBSD

Run the following commands on FreeBSD/riscv64:

``` shell
mkdir -p x
cd /tmp/longsocks-package

tar xzf ~/stage.tar.gz

./build-package.sh
```

=> longsocks-diald-0.1.0.pkg

Check package:

``` shell
mtr@freebsd:~/x $ pkg info -F ./longsocks-diald-0.1.0.pkg
longsocks-diald-0.1.0
Name           : longsocks-diald
Version        : 0.1.0
Origin         : net/longsocks-diald
Architecture   : FreeBSD:15:riscv64
Prefix         : /usr/local
Categories     :
Licenses       : MIT
Maintainer     : Markku Rossi <mtr@iki.fi>
WWW            : https://github.com/markkurossi/longsocks
Comment        : Longsocks reverse proxy dial daemon
Annotations    :
Flat size      : 4.81MiB
Description    :
Longsocks agent for maintaining outbound reverse-proxy tunnels.
mtr@freebsd:~/x $ pkg info -l -F ./longsocks-diald-0.1.0.pkg
longsocks-diald-0.1.0:
        /usr/local/etc/rc.d/diald
        /usr/local/sbin/diald
```

Install

``` shell
pkg add ./longsocks-diald-0.1.0.pkg
```

Check installed files:

``` shell
pkg info longsocks-diald
pkg info -l longsocks-diald
pw usershow longsocks
ls -ld /usr/local/etc/longsocks /var/db/longsocks
```

Once config and keys are initialized:

``` shell
sysrc diald_enable=YES
service diald start
service diald status
tail -f /var/log/messages
```

# Test Cross-Compilation

## Compile

``` shell
GOOS=freebsd GOARCH=riscv64 go test -c -o sysinfo-freebsd-riscv64.test
```

## Run @ FreeBSD/riscv64

``` shell
./sysinfo_freebsd_riscv64.test -test.v
```

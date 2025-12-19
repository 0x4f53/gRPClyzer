[![Golang](https://img.shields.io/badge/Golang-eee.svg?style=flat-square&logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/License-MIT-purple?style=flat-square&logo=libreoffice)](LICENSE)
[![Latest Version](https://img.shields.io/github/v/tag/0x4f53/gRPClyzer?label=Version&style=flat-square&logo=semver)](https://github.com/0x4f53/gRPClyzer/releases)

# gRPClyzer

A gRPC Discovery & Security Scanner

To be used for discovering and enumerating gRPC services. This tool can identify gRPC endpoints and map several vulnerabilities.

### Features

- **Service Discovery** - Scans for gRPC services on common ports
- **Reflection Enumeration** - Extracts full service definitions when reflection is enabled
- **TLS Detection** - Identifies TLS-enabled vs plaintext services
- **Auth Detection** - Identifies authentication requirements
- **JSON Output** - Machine-readable output for integration with other tools
- **Concurrent Scanning** - Fast scanning with configurable concurrency

## Installation

### From Source

```bash
git clone https://github.com/0x4f53/gRPClyzer.git
cd gRPClyzer
```

## Usage

### Basic Scan

```bash
# Scan a single target on default gRPC port
go run main.go -t localhost -p 50051

# Scan from a target file
go run main.go -T targets.txt -p 50051

# Scan multiple targets
go run main.go -t 192.168.1.1,192.168.1.2 -p 50051,9090
```

### Testing with [gRPC Goat](https://github.com/rootxjs/grpc-goat)

```bash
❯ go run main.go -t localhost -p 8001,8002,8003,8004,8005,8007,8008,8009 -v

    ⢀⡀ ⣏⡱ ⣏⡱ ⡎⠑ ⡇ ⡀⢀ ⣀⣀ ⢀⡀ ⡀⣀
    ⣑⡺ ⠇⠱ ⠇  ⠣⠔ ⠣ ⣑⡺ ⠴⠥ ⠣⠭ ⠏ 
- - - - - - - - - - - - - - - - - - -
 A gRPC Discovery & Security Scanner
        © 2025 Owais Shaikh
  github.com/0x4f53 • owais@0x4f.in

[*] Loaded signatures: 18 tokens, 16 service patterns

[*] Scanning 1 targets...
[*] Trying TLS connection to localhost:8005
[*] Trying TLS connection to localhost:8008
[*] Trying TLS connection to localhost:8007
[*] Trying TLS connection to localhost:8004
[*] Trying TLS connection to localhost:8009
[*] Trying TLS connection to localhost:8002
[*] Trying TLS connection to localhost:8003
[*] Trying TLS connection to localhost:8001
[*] Running deep security checks on localhost:8003...
[*] Testing for hardcoded/default authentication tokens...

[+] gRPC Service Found: localhost:8003
    TLS: true
    Security Findings (3):
      [MEDIUM] Server Reflection Enabled
      [MEDIUM] Self-Signed TLS Certificate
      [INFO] No Authentication Detected
[*] Trying plaintext connection to localhost:8008
[*] Trying plaintext connection to localhost:8007
[*] Trying plaintext connection to localhost:8004
[*] Trying plaintext connection to localhost:8005
[*] Trying plaintext connection to localhost:8009
[*] Trying plaintext connection to localhost:8002
[*] Trying plaintext connection to localhost:8001
[*] Running deep security checks on localhost:8002...
[*] Testing for hardcoded/default authentication tokens...
[*] Running deep security checks on localhost:8008...
[*] Testing for hardcoded/default authentication tokens...
[*] Running deep security checks on localhost:8009...
[*] Testing for hardcoded/default authentication tokens...
[*] Running deep security checks on localhost:8007...
[*] Testing for hardcoded/default authentication tokens...

[+] gRPC Service Found: localhost:8002
    TLS: false
    Security Findings (3):
      [HIGH] Plaintext gRPC (No TLS)
      [MEDIUM] Server Reflection Enabled
      [INFO] No Authentication Detected

[+] gRPC Service Found: localhost:8008
    TLS: false
    Security Findings (3):
      [HIGH] Plaintext gRPC (No TLS)
      [MEDIUM] Server Reflection Enabled
      [INFO] No Authentication Detected

[+] gRPC Service Found: localhost:8007
    TLS: false
    Security Findings (3):
      [HIGH] Plaintext gRPC (No TLS)
      [MEDIUM] Server Reflection Enabled
      [INFO] No Authentication Detected

[+] gRPC Service Found: localhost:8009
    TLS: false
    Security Findings (3):
      [HIGH] Plaintext gRPC (No TLS)
      [MEDIUM] Server Reflection Enabled
      [INFO] No Authentication Detected
[*] Running deep security checks on localhost:8001...
[*] Testing for hardcoded/default authentication tokens...

[+] gRPC Service Found: localhost:8001
    TLS: false
    Security Findings (3):
      [HIGH] Plaintext gRPC (No TLS)
      [MEDIUM] Server Reflection Enabled
      [INFO] No Authentication Detected
```


### Command Line Options

```bash
❯ go run main.go -h
Usage:
  -T string
        File containing targets
  -blind
        Enable blind enumeration
  -c int
        Concurrency (default 10)
  -call string
        Call method (Service/Method)
  -no-plain
        Skip Plaintext
  -no-tls
        Skip TLS
  -o string
        Output JSON file
  -p string
        Ports to scan (default "50051,9090,443,8443,9000")
  -sigs string
        Path to signatures YAML file (default "signatures.yaml")
  -t string
        Target host(s)
  -timeout int
        Connection timeout (default 5)
  -v    Verbose output
```



## Legal Disclaimer

This tool is intended for **authorized security testing only**. Only scan systems you have explicit permission to test. Unauthorized access to computer systems is illegal.

## Contribution

This tool needs contributors to grow and become extremely versatile and powerful. Please read the [contributing documentation](contributing.md) if you'd like to contribute.

## License

Multimedia licensed under [![License: CC BY-NC-SA 4.0](https://licensebuttons.net/l/by-nc-sa/4.0/80x15.png)](https://creativecommons.org/licenses/by-nc-sa/4.0/)

[Copyright © 2024 Owais Shaikh](LICENSE)

## Donate

If you'd like to donate to me, [visit my GitHub Sponsors page](https://github.com/sponsors/0x4f53).




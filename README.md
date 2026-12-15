# Zibens

Encrypted peer-to-peer file sharing for Windows, macOS and Linux.

[Download Zibens](https://github.com/oskarssarns/zibens/releases)

## Network

**Automatic** uses one address from your system’s internet route. Open **Advanced network settings** to limit transfers to your local subnet or select a specific address, such as your VPN’s.

- For VPN-only transfers, use your VPN’s kill switch.
- UPnP is off by default. Enabling it can open a router port and reveal your public IP.
- Enable **Allow other private subnets** only for trusted links.

## Build from source

Install stable Rust and a C compiler. Windows MSVC also requires the Windows SDK.

```sh
cargo build --release --locked
```

Find the executable in `target/release/`.

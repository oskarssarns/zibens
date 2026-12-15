# zibens
Lightning-fast, secure, serverless peer-to-peer file sharing

## Download

Prebuilt packages are listed under [GitHub Releases](https://github.com/oskarssarns/zibens/releases) when a release is available. The Debian and Ubuntu package installs Zibens, its launcher, and its icon together.

## Build from source

Download the source archive for the release you want, or check out the matching Git tag. Install a current stable Rust toolchain and a C compiler. For Windows with Rust's MSVC toolchain, install the Windows SDK as well.

Run this from the source directory.

```sh
cargo build --release --locked
```

The executable is `target/release/zibens` on Linux and macOS and `target/release/zibens.exe` on Windows. The Windows executable includes the icon.

- For a Debian or Ubuntu package, build on the target distribution with `cargo-deb` using `cargo deb --locked --maintainer 'Name <email>'`.
- For a macOS application bundle with the icon, use `cargo bundle --release` with `cargo-bundle`.

## Choosing a network

On the sender's file review screen, **Automatic** binds one address. Zibens asks
the OS which source it would use for 1.1.1.1, without sending a UDP payload.
It tries 2606:4700:4700::1111 only if IPv4 reports no network or address.
This samples an internet route, which can differ from a split-tunnel VPN route.
If offline or using a private VPN, open **Advanced network settings**.

- **Local network only** uses a private address and checks the peer against
  the selected subnet. It does not open a router port.
- **Specific interface** binds the exact address you choose. Zibens checks
  the interface and return route at connection and before sending files.
  If a VPN disconnects, Zibens does not retry on another address. For continuous
  VPN enforcement use your VPN's kill switch. An address binding cannot enforce
  OS routing changes during an active transfer.
- **UPnP** is off by default. For direct internet sharing behind a home router,
  select its private IPv4 interface and enable UPnP for that link. This may
  expose your public IP and open an inbound port. A private address alone
  requires a reachable LAN or VPN. Carrier NAT can prevent direct connections.

Receivers use OS routing. For trusted links across routed private subnets,
enable **Allow other private subnets** for that connection. This relaxes the
subnet check and does not verify that traffic passes through a VPN.

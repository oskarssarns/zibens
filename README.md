# Zibens

Encrypted peer-to-peer file sharing for Windows, macOS and Linux.

[Download Zibens](https://github.com/oskarssarns/zibens/releases)

## Network

**Automatic** uses the current internet route and includes public IPv6 when it uses the same adapter. For private IPv4, Zibens asks the local router for a temporary TCP port using PCP, NAT-PMP, then UPnP. This can take up to five seconds. The receiver tries the addresses in the link until the sender authenticates. No relay or external discovery service is required.

- **Creating a link may open a router port and reveal your public IP** to anyone with the link. Zibens requests removal when sharing ends. If cleanup fails, the lease can remain until it expires.
- Turn off **Allow temporary router port mapping** in **Advanced network settings** to skip router requests. Public addresses can still appear in the link.
- **Local network only** restricts connections to the selected subnet and skips mapping. For VPN sharing, select the VPN address under **Specific interface**, leave mapping off and use your VPN’s kill switch.
- Zibens accepts UPnP replies only from the selected interface’s gateway and contacts it directly. If the gateway cannot be identified, or a different device handles UPnP, automatic mapping may be unavailable.
- A public address does not guarantee reachability. If a firewall or carrier NAT blocks incoming connections, try sending from the other network or use a shared VPN.
- Enable **Allow other private subnets** only for trusted links.

## Security

Treat invitation links as secrets. Compare the verification symbols with the intended receiver before approving a transfer. Zibens rejects invitations containing loopback addresses.

Zibens leaves host firewall rules unchanged. Linux session workers use `no_new_privs` to prevent gaining extra privileges when executing programs. The workers share the application process and its existing permissions.

## Build from source

Install stable Rust and a C compiler. Windows MSVC also requires the Windows SDK.

```sh
cargo build --release --locked
```

Find the executable in `target/release/`.

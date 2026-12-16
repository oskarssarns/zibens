# Zibens

Encrypted peer-to-peer file sharing for Windows, macOS and Linux.

[Download Zibens](https://github.com/oskarssarns/zibens/releases)

## Send in either direction

The person who creates the link accepts the incoming connection. If only one computer can accept connections, let it create the link for both directions.

- When that computer sends, choose **Share files** and **Create link** as usual.
- When it receives, choose **Receive files**, click **No link? Create a receive link**, choose a folder and click **Create receive link**. Send the link privately. On the other computer, choose **Share files**, select files, click **Use a receive link** and paste the link.

Both computers need a version supporting receive links. Compare all six symbols over a trusted channel. The receiver approves the connection, the sender approves sharing the file list, and the receiver reviews the list before saving.

## Network

**Automatic** uses the current internet route and includes public IPv6 when it uses the same adapter. For private IPv4, Zibens asks the local router for a temporary TCP port using PCP, NAT-PMP, then UPnP. This can take up to five seconds. The connecting computer tries the addresses in the link until the link creator authenticates. No relay or external discovery service is required.

- **Creating a link may open a router port and reveal your public IP** to anyone with the link. Zibens requests removal when sharing ends. If cleanup fails, the lease can remain until it expires.
- Turn off **Temporary router port mapping** in **Advanced network settings** to skip router requests. Public addresses can still appear in the link.
- **Local network only** restricts connections to the selected subnet and skips mapping. For VPN sharing, select the VPN address under **Specific interface**, leave mapping off and use your VPN’s kill switch.
- Zibens accepts UPnP replies only from the selected interface’s gateway and contacts it directly. If the gateway cannot be identified, or a different device handles UPnP, automatic mapping may be unavailable.
- A public address does not guarantee reachability. If a firewall or carrier NAT blocks incoming connections, try creating the link on the other network or use a shared VPN.
- Enable **Use other private subnets** in **Advanced network settings** only for trusted links.

## Security

Treat invitation links as secrets. Compare the verification symbols with the intended receiver before approving a transfer. Zibens rejects invitations containing loopback addresses.

On Linux, Zibens asks once about firewall help when you first create a link with router mapping enabled. Choose **Enable and create link** or **Continue without it**. Change your choice later under **Advanced network settings → Temporary firewall access**. When the router maps an IPv4 port, this option requests incoming TCP access from any IP to that single local address and port in the network interface’s firewalld zone. The system may ask for authorization. Zibens requests removal after connection approval or cancellation. The rule expires after 15 minutes even if removal fails. This option does not cover other Linux firewalls, IPv6 or unmapped ports.

Windows and macOS manage incoming app permissions. Allow Zibens if prompted on the network you intend to use. System policy may prevent a prompt or block access. If neither computer can accept an incoming connection, use a shared VPN.

Linux session workers use `no_new_privs` to prevent gaining extra privileges when executing programs. The workers share the application process and its existing permissions.

## Build from source

Install stable Rust and a C compiler. Windows MSVC also requires the Windows SDK.

```sh
cargo build --release --locked
```

Find the executable in `target/release/`.

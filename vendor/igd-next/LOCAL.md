# Local igd-next subset

Based on the MIT-licensed igd-next 0.18.0 crates.io release. Keep LICENSE with the source.
Zibens uses the synchronous client. The asynchronous backend, examples and their
dependencies are omitted. The local changes pin discovery to the interface gateway,
retain the multicast SSDP Host for direct requests, and keep HTTP traffic on the gateway.
Revisit the fork when upstream supports these constraints.

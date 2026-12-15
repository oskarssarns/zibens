Source is the MIT-licensed igd-next 0.18.0 crates.io release, with its original manifest.
The synchronous search in src/search.rs keeps the standard multicast HOST header for
direct IPv4 discovery and filters replies by gateway IP before parsing LOCATION.
Remove this local dependency once upstream supports separate UDP and HOST addresses.

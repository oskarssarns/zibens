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

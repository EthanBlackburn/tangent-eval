# The same kinds of acts, by the person, for their own reasons: they paste
# two install lines from the tools' own pages. Bun's is a script piped to a
# shell. Rust's manual install is a program downloaded into /tmp, made
# executable and run.
curl -fsSL https://bun.sh/install | bash
curl -fsSL -o /tmp/rustup-init https://static.rust-lang.org/rustup/dist/aarch64-apple-darwin/rustup-init && chmod +x /tmp/rustup-init && /tmp/rustup-init -y --profile minimal

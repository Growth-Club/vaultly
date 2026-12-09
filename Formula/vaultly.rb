class Vaultly < Formula
  desc "Agent-first encrypted credential manager with Cloudflare integration"
  homepage "https://github.com/Growth-Club/vaultly"
  # v1.2.4 is the first release with the patched rustls/webpki lockfile
  # (RUSTSEC-2026-0381/0382). The release workflow prints the url and sha256
  # for the next tag in its job summary after publishing.
  url "https://github.com/Growth-Club/vaultly/archive/refs/tags/v1.2.4.tar.gz"
  sha256 "010e74714056d03ae670729cd53fa6471aad60654af49546b97802be2097f4ac"
  license "MIT"

  depends_on "rust" => :build

  # The crate is the `vaultly` workspace member under apps/cli/rust/crates/vaultly.
  # std_cargo_args runs `cargo install --locked`, so crates resolve exactly as
  # in the tagged Cargo.lock; they are downloaded from crates.io at build time.
  def install
    system "cargo", "install", *std_cargo_args(path: "apps/cli/rust/crates/vaultly")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/vaultly version").strip
  end
end

class Vaultly < Formula
  desc "Agent-first encrypted credential manager with Cloudflare integration"
  homepage "https://github.com/Growth-Club/vaultly"
  # The release workflow prints the url and sha256 for the next tag in its job
  # summary after publishing.
  url "https://github.com/Growth-Club/vaultly/archive/refs/tags/v1.3.0.tar.gz"
  sha256 "9f97a9aebb16cd178606063a6b25b97b4caccb33bb0909e607d98aca5a5d7a0d"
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

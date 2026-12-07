class Vaultly < Formula
  desc "Agent-first encrypted credential manager with Cloudflare integration"
  homepage "https://github.com/Growth-Club/vaultly"
  url "https://github.com/Growth-Club/vaultly/archive/refs/tags/v1.2.0.tar.gz"
  sha256 "568863336b84f2e022436abf34c8bda59f8f8259a02a9099649bfc1008ab55ff"
  version "1.2.0"
  license "MIT"

  depends_on "rust" => :build

  # The crate is the `vaultly` workspace member under apps/cli/rust/crates/vaultly.
  # std_cargo_args(path:) keeps the formula offline-friendly and free of
  # network fetches at audit time (no vendoring required).
  def install
    system "cargo", "install", *std_cargo_args(path: "apps/cli/rust/crates/vaultly")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/vaultly version").strip
  end
end

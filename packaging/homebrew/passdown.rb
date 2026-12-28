# typed: false
# frozen_string_literal: true

# Placeholder Homebrew formula template for the Passdown v0.1.0 release.
# All-zero sha256 values fail closed until replaced with published release
# archive checksums from GitHub Releases.
class Passdown < Formula
  desc "Pass what one coding agent learns to the next"
  homepage "https://github.com/mattpjohnston/passdown"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/mattpjohnston/passdown/releases/download/v#{version}/passdown-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    on_intel do
      url "https://github.com/mattpjohnston/passdown/releases/download/v#{version}/passdown-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/mattpjohnston/passdown/releases/download/v#{version}/passdown-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    on_intel do
      url "https://github.com/mattpjohnston/passdown/releases/download/v#{version}/passdown-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "passdown"
  end

  test do
    assert_match "passdown #{version}", shell_output("#{bin}/passdown --version")
    assert_match "8/8 passed", shell_output("#{bin}/passdown self-test --format plain")
  end
end

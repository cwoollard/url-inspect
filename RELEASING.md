# Creating a release

1. Run `mise run check` and review the changes. Commit `Cargo.lock`.
2. Update the version in `Cargo.toml`, regenerate the lockfile if needed, and update `CHANGELOG.md`. Keep `rust-toolchain.toml` and `mise.toml` aligned when changing Rust.
3. Commit and push, then push a matching version tag:

   ```sh
   git tag v0.1.3
   git push origin v0.1.3
   ```

4. The draft-release workflow checks the tag against the Cargo version, tests/builds macOS ARM64, macOS Intel and Linux x86_64 musl, and produces binary archives, a source-only archive and `SHA256SUMS`.
5. Review the workflow results and draft release. Publish it through GitHub when ready. It is intentionally created as a **draft**; public mise and Homebrew users cannot install draft assets.
6. Update the Homebrew formula in [cwoollard/homebrew-tap](https://github.com/cwoollard/homebrew-tap) (`Formula/url-inspect.rb`): change the version in the three release URLs to the new tag, and copy each archive's checksum from the release's `SHA256SUMS`. Check it with `brew style Formula/url-inspect.rb`, commit and push. Users then get it with `brew upgrade url-inspect`.

The initial workflow does not produce Windows or Linux ARM64 release assets. CI still checks Windows source builds. Additional release targets can be added once their build environments are tested.

After publishing, users with a matching platform can install the binary through mise:

```sh
mise use -g github:cwoollard/url-inspect@0.1.3
```

On platforms without a release binary, users with Rust can install from the Git tag:

```sh
mise use -g rust@stable
mise use -g 'cargo:https://github.com/cwoollard/url-inspect@tag:v0.1.3'
```

No custom mise plugin is required. A source archive alone is not an installable binary asset for mise's GitHub backend.

# Source-only packaging

```sh
mise run source-archive
```

This creates `dist/url-inspect-v0.1.3-source.tar.gz` using Python 3. It includes project sources, tests, documentation, mise/toolchain files, packaging scripts and GitHub workflows. Build outputs, Git history, environment files and machine-specific mise settings are excluded. The archive has a single `url-inspect/` top-level directory.

If your organisation restricts GitHub Actions, allow the official checkout, upload-artifact and download-artifact actions used in these workflows. The release workflow needs permission to create a draft release.

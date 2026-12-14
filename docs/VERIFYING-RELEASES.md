# Verifying releases

From 0.4.0, every Indefessus release comes with evidence of where it was built. This page shows how to check it, and says plainly what the checks prove and what they do not.

> **Provisional.** The commands marked *provisional* below need a real release attestation, which first exists with the release candidate v0.4.0-rc.1. They follow GitHub's documentation, but have not yet been run against an Indefessus release. They will be confirmed or corrected after that run. The checksum commands in step 2 are already checked.

## What each release contains

Every release has exactly these 12 files, plus GitHub's automatic source `.zip` and `.tar.gz`:

| File | What it is |
| --- | --- |
| `indefessus-linux-x86_64` | Program for Linux on Intel or AMD |
| `indefessus-linux-arm64` | Program for Linux on ARM |
| `indefessus-macos-arm64` | Program for Apple Silicon Macs |
| `indefessus-macos-x86_64` | Program for Intel Macs |
| `indefessus-windows-x86_64.exe` | Program for Windows |
| `<program>.sha256` (five files) | The SHA-256 of one program each |
| `SHA256SUMS` | The SHA-256 of all five programs, one line each |
| `indefessus-<version>.spdx.json` | The SBOM: the Rust crates the program depends on, as cargo-sbom lists them (SPDX 2.3) |

The SBOM does not list every crate involved in building the program. It follows the program's ordinary dependencies, including procedural macros and dependencies used only on some platforms, but leaves out crates that are only build-time tools, such as the helpers that build scripts use to compile C code or find system libraries. Each release's check compares the SBOM with that set, worked out from `cargo metadata`, so a crate missing from it or added to it stops the release.

The release workflow also makes eight attestations, signed through GitHub's Sigstore integration:

- **A1 to A5:** build provenance for each of the five programs, made in the job that built it.
- **S:** provenance for the SBOM file, made in the job that generated and checked it.
- **B:** the SBOM attached to the five programs, so it is on record as describing them.
- **C:** provenance for `SHA256SUMS`.

## What you need

- For step 2, only `sha256sum` (Linux), `shasum` (macOS) or PowerShell (Windows).
- For the other steps, the [GitHub CLI](https://cli.github.com) (`gh`), signed in, and `jq` for step 5.

Use GitHub CLI 2.67.0 or newer for the attestation steps. Versions before 2.49.0 have no `gh attestation` command, and versions 2.49.0 to 2.66.x can report success when a file has no attestation at all (CVE-2025-25204). Check with `gh --version`.

In the commands below, replace `<tag>` with the release tag (for example `v0.4.0`), `<version>` with the same without its `v` (for example `0.4.0`), and `<program>` with the file you downloaded (for example `indefessus-linux-x86_64`).

Steps 3 and 5 to 7 use the same identity flags each time. They say which repository, which workflow, which tag, and that the build must have run on a GitHub-hosted runner:

```
--repo keldxd/indefessus --signer-workflow keldxd/indefessus/.github/workflows/release.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

They are written `<id flags>` below. Type them out in full.

## 1. Download

*Needs a published release.*

```
gh release download <tag> -R keldxd/indefessus -p <program> -p <program>.sha256 -p SHA256SUMS -p indefessus-<version>.spdx.json
```

You can also download the same files from the Releases page in your browser.

## 2. Check the checksum

This shows the file you got is the one listed in `SHA256SUMS`. Run it in the folder with the downloads.

Linux:

```
sha256sum -c SHA256SUMS --ignore-missing
```

macOS (for the Apple Silicon program; use `indefessus-macos-x86_64` for Intel):

```
grep ' indefessus-macos-arm64$' SHA256SUMS | shasum -a 256 -c
```

Windows PowerShell:

```
$want = ((Select-String -Path SHA256SUMS -Pattern ' indefessus-windows-x86_64.exe$').Line -split ' ')[0]
(Get-FileHash indefessus-windows-x86_64.exe -Algorithm SHA256).Hash.ToLower() -eq $want
```

Each program's own `.sha256` file still works as before, for example `sha256sum -c indefessus-linux-x86_64.sha256`.

A checksum on its own only shows the file was not changed on the way to you. The next steps show where it came from.

## 3. Check where the program was built (A)

*Provisional.*

```
gh attestation verify <program> <id flags>
```

## 4. Check which commit it was built from

*Partly provisional.* Find the commit the tag points to:

```
git ls-remote https://github.com/keldxd/indefessus 'refs/tags/<tag>*'
```

If there is a line ending in `^{}`, the tag is annotated and that line's hash is the commit. Otherwise use the hash on the plain `refs/tags/<tag>` line. Then repeat step 3 with that commit:

```
gh attestation verify <program> <id flags> --source-digest <commit>
```

## 5. Check the SBOM attached to the program (B)

*Provisional.* This takes the SBOM out of the attestation for your program and compares it with the SBOM file you downloaded:

```
gh attestation verify <program> <id flags> --predicate-type https://spdx.dev/Document/v2.3 --format json --jq '.[].verificationResult.statement.predicate' > attested.spdx.json
jq -S . attested.spdx.json > a.json
jq -S . indefessus-<version>.spdx.json > b.json
cmp a.json b.json
```

`cmp` prints nothing when the two are the same. The `--jq` path is the one GitHub's documentation shows; it will be confirmed on the first release.

## 6. Check where the SBOM file came from (S)

*Provisional.*

```
gh attestation verify indefessus-<version>.spdx.json <id flags>
```

## 7. Check where SHA256SUMS came from (C)

*Provisional.*

```
gh attestation verify SHA256SUMS <id flags>
```

## What a successful check proves

- **For each file:** its SHA-256 matches an attestation signed through GitHub's Sigstore integration. The attestation was made by keldxd/indefessus's `release.yml`, on a GitHub-hosted runner, for the named tag and commit.
- **For the SBOM:** that same run published that SBOM as describing those five programs.

## What it does not prove

- That the source code is free of bugs, back doors or vulnerabilities.
- That the dependencies are safe, or that the SBOM is complete.
- Which job inside the run produced a file.
- That whoever pushed the tag was allowed to.
- That GitHub itself was not compromised.

Also:

- The programs are still not code-signed, so Windows and macOS may still warn you the first time (see the README).
- GitHub's automatic source `.zip` and `.tar.gz` are not covered by any attestation.
- To verify without a network connection, see GitHub's page on [verifying attestations offline](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/verifying-attestations-offline).

# Auto Select startup-scan integration

This repository now applies `patches/autoselect-startup-scan.patch` to the pinned
`vendor/xray-core` source before building both:
- `zedcore.aar` in `.github/workflows/zedcore.yml`
- desktop Xray binaries in `.github/workflows/xray.yml`

The pinned upstream revision in `pins.txt` is intentionally unchanged. The patch
is applied during CI after `scripts/fetch.sh`, and is checked before application.
The patch script is idempotent for local repeated runs.

After pushing these changes to the `main` branch, run the `zedcore` and `xray`
workflows (or let the path-filtered push trigger them). Record the resulting
release tags from the workflow logs. Then update `tools/cores.txt` in the
ZedSecure app repository to those exact tags and rebuild the app packages.

Validation:
- Patch application was checked against the supplied Xray source archive.
- Workflow YAML structure is checked locally for basic syntax/anchors.
- CI build and Go tests still need to run on GitHub Actions using Go 1.27.5,
  JDK 21 and Android NDK 28.2.13676358.

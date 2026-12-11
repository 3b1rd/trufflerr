# Contributing

Thanks for helping improve Trufflerr.

## Before opening a pull request

1. Keep user-facing text and source comments in English.
2. Run `gofmt -w ./cmd ./internal ./tools`.
3. Run `go test ./...` and `go vet ./...`.
4. Test hardware-facing changes on the target Linux device when possible.
5. Describe the hardware, adapter chipset, kernel, and reproduction steps for driver-specific issues.

Keep changes focused and avoid including PCAPNG captures, database files, local settings, or generated binaries in commits.

By submitting a contribution, you agree that it may be distributed under the project's MIT License.

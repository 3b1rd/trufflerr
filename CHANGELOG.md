# Changelog

## [0.0.0.1] - 2026-12-11

### Added
- English-only project documentation and source comments.
- MIT license, contribution guidelines, and security reporting guidance.
- `-version` flag for release identification.
- Explicit idle startup: no capture file is created and no packets are recorded until the operator starts a session.
- RIGHT on the startup radio selector confirms the highlighted interface.

### Changed
- The Capture menu action starts a new recording when the device is idle; while a file is open it toggles pause/resume.
- The initial `-out` path is consumed by the first user-started recording only.
- Startup packet filtering defaults to drop-all until capture is enabled.

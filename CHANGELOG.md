# Changelog

## 1.0.1

- Added a readable default console summary and tabbed GUI report sections.
  Refreshed text exports and clarified local expiry times and full-day rounding.
- Clarified batch exports, chain terminology, and public Gallery release steps.
- Introduced versioned reports, structured subject alternative names, key size,
  expiry warnings, diagnostic reason codes, and chain-policy evidence. The SAN
  report format has changed from formatted text to structured records.
- Added selected-IP endpoint inspection with SNI, negotiated TLS information,
  pipeline and GUI batch inspection, and configurable GUI inspection settings.
- Added `-WhatIf` and `-Confirm` support for report exports and prepared an
  approval-gated Gallery publishing workflow.
- Corrected trust classification so only a successfully built chain is reported as trusted.
- Added a configurable HTTPS endpoint timeout.
- Rejected exports that contain no inspection reports.
- Improved GUI runspace and password cleanup.
- Added module Gallery metadata and Windows CI scaffolding.
- Added local build automation for manifest validation, tests, optional static analysis, and module staging.
- Added empty-export and multiple-report JSON regression tests.
- Documented local testing, timeout limits, report interpretation, and PFX password disposal.

## 1.0.0 (tag only)

- Initial repository tag with public certificate, PFX/P12, Windows store, and HTTPS endpoint inspection.
- Text, JSON, and CSV report exports.
- Windows Forms graphical interface.

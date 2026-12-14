# RELEASE NOTES

## 2.0.12 (Dec 15, 2026)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.
* Updated certificate templates to use the latest CPS v12 format.
* Upgraded the CPS API version used for enrollment requests from v11 to v12.
* Bumped minimum required Python version to 3.11.

## 2.0.11 (Sep 25, 2026)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.10 (Jul 6, 2026)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.9 (May 12, 2026)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.8 (Feb 24, 2026)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.
* Bumped minimum required Python version to 3.10 to align with the `edgegrid-python` library requirement.

## 2.0.7 (Feb 3, 2026)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

### BUG FIXES:

* Fixed an issue where the CPS CLI crashed with a `JSONDecodeError` when the API returned an empty response body.

## 2.0.6 (Dec 18, 2025)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.5 (Jul 17, 2025)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.4 (May 23, 2025)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.3 (Apr 16, 2025)

### FEATURES/ENHANCEMENTS:

* Unified exit codes to return `1` in all erroneous situations and corrected error messages.
* Updated various dependencies.

## 2.0.2 (Dec 10, 2024)

### FEATURES/ENHANCEMENTS:

* Modified code to use `yaml.SafeLoader` to improve security when loading `yaml` configuration files.
* Updated various dependencies.

## 2.0.1 (Jun 18, 2024)

### FEATURES/ENHANCEMENTS:

* Updated various dependencies.

## 2.0.0 (Jan 18, 2023)

### BREAKING CHANGES:

* Changed default section from `cps` to `default`.
* Updated to v11 for:
  * create, update enrollment API call
  * accept to get enrollments

### FEATURES/ENHANCEMENTS:

* Added support for arm64.
* Updated various dependencies.
* Third party cert: modified `status` to show both ecsda and rsa csr.
* Third party cert: modified `proceed` to allow upload of signed ecdsa or rsa.
* Added support for `--force-renewal` (optional) argument for updates.

### BUG FIXES:

* Fixed a case when listing enrollments didn't show updates on enrollment after having it cached.
* Fixed a non-recognizing `accountkey` option ([#48](https://github.com/akamai/cli-cps/issues/48)).
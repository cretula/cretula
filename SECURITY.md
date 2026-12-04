# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

Only the latest release of the latest 0.x minor receives security fixes. 0.1.x is that line today. When a newer 0.x minor is released, this table is updated and the older minor is no longer supported.

"Supported versions" means the rows of this table.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub Private vulnerability reporting: open this repository's **Security** tab and choose **Report a vulnerability**. Include the version, the feature flags you built with, and the smallest input or steps that reproduce the problem.

Reports about cryptography are in scope. That covers how signatures are checked, which algorithms are used, and how keys are handled. See [docs/security/KEY_MANAGEMENT.md](docs/security/KEY_MANAGEMENT.md).

You may also report a vulnerability to the commercial contact listed in [LICENSING.md](LICENSING.md).

The first response to a report is best effort. No number of days is promised.

Coordinated disclosure is 90 days. Please wait 90 days after the report before you publish the details.

Questions about licensing are not security reports. Send them to the commercial contact listed in [LICENSING.md](LICENSING.md).

## What the engine does and does not do

cretula checks signatures. It does not sign, and it has no private key.

It does not authenticate the caller. It does not keep a read audit of who read the store.

Access control is the permissions on the store files. On Windows, cretula does not guarantee mode 0600.

Store files are not encrypted. See [docs/security/DISK_ENCRYPTION.md](docs/security/DISK_ENCRYPTION.md).

Anyone who can write the store file can affect the local grading results and the local write checks that use them. cretula re-verifies signatures itself. The stored grading results have no key protection.

## Checking a release

How to check a release is in [VERIFYING.md](VERIFYING.md).

The first check is trust on first use. After that, rely on key continuity. Keep the `allowed_signers` file from a release you already trust, and use that file to check the next release.

Get the fingerprint from a release you already trust, or from a channel outside this repository and its GitHub account. Do not get the fingerprint from the release you are checking.

## Facts and threat model

The facts sheet will be [docs/security/FACTS.md](docs/security/FACTS.md) (to be added in 0.2).

The threat model will be [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) (to be added in 0.2).

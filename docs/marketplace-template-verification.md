# Marketplace template verification

Verified marketplace downloads require an independently configured trusted
Ed25519 public key; the same requirement applies on each cached read.
Unversioned legacy signed envelopes contain the template, signature, embedded
public key, and signer metadata. The signature covers the canonical
`serde_yaml_neo` serialization of the template only. The envelope's embedded
key, signer name, organization, email and timestamp are informational, not
authenticated identity or time. Obtain trusted keys through a separate
authenticated operator-controlled channel. An unsupported envelope version or
unexpected top-level field is rejected; it is not interpreted as a legacy
signature.

A caller who deliberately requires unsigned community templates can explicitly
set `with_verify_downloaded(false)`; this disables signature verification for
both downloads and cache reads. Verification failure never invokes this
setting automatically. Treat unsigned templates as untrusted input. Sync
materializes the selected template in a local directory; the resulting plain
template is not a portable signed envelope. Preserve the original verified
cache envelope for checks against the current trusted key.

This is a legacy Ed25519 policy only, not post-quantum authentication.
Future algorithm-aware signed formats require explicit versioning, key
provisioning and independent verification.

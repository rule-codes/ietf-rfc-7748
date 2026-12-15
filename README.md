# ietf-rfc-7748

Use this package for X25519 key agreement, the Diffie-Hellman function over Curve25519 of RFC 7748. Call `IETF.RFC.`7748`.X25519.publicKey(for:)` to make the public key of a 32-byte private key, and `sharedSecret(privateKey:publicKey:)` to agree on a secret with the other party's public key. `multiply(_:_:)` is the function X25519(k, u) itself.

## Laws

- Results match the test vectors of RFC 7748 section 5.2, the 1 and 1000 iterations included, and the Diffie-Hellman example of section 6.1.
- Scalars, u-coordinates and results are 32 bytes, little-endian. The scalar is clamped and the most significant bit of the u-coordinate is masked, as section 5 says. A u-coordinate of p or more is accepted and reduced.
- The running time and the memory accessed do not depend on the private key or the u-coordinate: the ladder swaps with a mask, never a branch, and the field arithmetic has no branch or index that depends on a secret.
- `sharedSecret(privateKey:publicKey:)` gives nil when the result is all zero, the check section 6.1 allows. The check does not stop at the first byte that is not zero.

#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_7748
    import Testing

    extension Allocations {
        @Test
        func `IETF RFC 7748 calls on 32 bytes allocate nothing`() {
            let base = IETF.RFC.`7748`.X25519.base
            Self.record("IETF.RFC.`7748`.Curve25519.Field.init(littleEndian:)", expected: 0) {
                Benchmark.consume(IETF.RFC.`7748`.Curve25519.Field(littleEndian: base))
            }
            Self.record("IETF.RFC.`7748`.X25519.multiply(_:_:)", expected: 0) {
                Benchmark.consume(IETF.RFC.`7748`.X25519.multiply(base, base))
            }
            Self.record("IETF.RFC.`7748`.X25519.publicKey(for:)", expected: 0) {
                Benchmark.consume(IETF.RFC.`7748`.X25519.publicKey(for: base))
            }
            Self.record("IETF.RFC.`7748`.X25519.sharedSecret(privateKey:publicKey:)", expected: 0) {
                Benchmark.consume(IETF.RFC.`7748`.X25519.sharedSecret(privateKey: base, publicKey: base))
            }
        }
    }
#endif

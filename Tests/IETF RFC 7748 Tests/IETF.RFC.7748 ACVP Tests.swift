import IETF_RFC_7748
import Testing

@Suite
struct `IETF.RFC.7748 ACVP Tests` {

    typealias X25519 = IETF.RFC.`7748`.X25519

    static func masked(_ publicKey: [UInt8]) -> [UInt8] {
        var result = publicKey
        result[31] &= 0x7F
        return result
    }

    @Test
    func `every Curve25519 sample case of NIST is present`() {
        #expect(ACVP.agreements.count == 25)
        #expect(ACVP.pairs.count == 10)
        #expect(ACVP.verifications.count == 16)
    }

    @Test(arguments: ACVP.agreements)
    func `both sides reach the shared secret NIST states`(test: ACVP.Agreement) {
        let server = key(test.privateServer)
        let iut = key(test.privateIut)
        #expect(octets(X25519.publicKey(for: server)) == hex(test.publicServer))
        #expect(octets(X25519.publicKey(for: iut)) == hex(test.publicIut))
        #expect(X25519.sharedSecret(privateKey: iut, publicKey: key(test.publicServer)).map(octets) == hex(test.shared))
        #expect(X25519.sharedSecret(privateKey: server, publicKey: key(test.publicIut)).map(octets) == hex(test.shared))
    }

    @Test(arguments: ACVP.pairs)
    func `the public key is the one NIST states`(test: ACVP.Pair) {
        #expect(octets(X25519.publicKey(for: key(test.privateKey))) == hex(test.publicKey))
    }

    @Test(arguments: ACVP.verifications.filter(\.passes))
    func `a public key NIST passes is the one of its private key`(test: ACVP.Verification) {
        let publicKey = hex(test.publicKey)
        let scalar = key(test.privateKey)
        #expect(octets(X25519.publicKey(for: scalar)) == Self.masked(publicKey))
        #expect(
            octets(X25519.multiply(scalar, key(test.publicKey)))
                == octets(X25519.multiply(scalar, InlineArray { Self.masked(publicKey)[$0] }))
        )
    }

    @Test
    func `the public keys NIST fails have a length no key can have`() {
        let failed = ACVP.verifications.filter { !$0.passes }
        #expect(failed.count == 8)
        #expect(failed.allSatisfy { hex($0.publicKey).count != 32 })
    }
}

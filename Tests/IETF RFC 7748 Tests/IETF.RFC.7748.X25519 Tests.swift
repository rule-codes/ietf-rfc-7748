import IETF_RFC_7748
import Testing

enum `IETF.RFC.7748.X25519 Tests` {}

extension `IETF.RFC.7748.X25519 Tests` {
    @Suite struct Test {
        @Suite struct Unit {}
    }
}

extension `IETF.RFC.7748.X25519 Tests`.Test.Unit {

    @Test
    func `RFC 7748 section 5.2 test vectors`() {
        #expect(
            IETF.RFC.`7748`.X25519.multiply(
                hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
            ) == hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        )
        #expect(
            IETF.RFC.`7748`.X25519.multiply(
                hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
            ) == hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        )
    }

    @Test
    func `RFC 7748 section 5.2 iterations`() {
        var k = IETF.RFC.`7748`.X25519.base
        var u = IETF.RFC.`7748`.X25519.base
        func step() {
            let result = IETF.RFC.`7748`.X25519.multiply(k, u)
            u = k
            k = result
        }
        step()
        #expect(k == hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"))
        for _ in 1..<1000 {
            step()
        }
        #expect(k == hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"))
    }

    @Test
    func `RFC 7748 section 6.1 Diffie-Hellman`() {
        let alicePrivate = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        let alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        let bobPrivate = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        let bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        #expect(IETF.RFC.`7748`.X25519.publicKey(for: alicePrivate) == alicePublic)
        #expect(IETF.RFC.`7748`.X25519.publicKey(for: bobPrivate) == bobPublic)
        #expect(IETF.RFC.`7748`.X25519.sharedSecret(privateKey: alicePrivate, publicKey: bobPublic) == shared)
        #expect(IETF.RFC.`7748`.X25519.sharedSecret(privateKey: bobPrivate, publicKey: alicePublic) == shared)
    }

    @Test
    func `shared secret refuses a point of small order`() {
        let privateKey = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        #expect(IETF.RFC.`7748`.X25519.sharedSecret(privateKey: privateKey, publicKey: [UInt8](repeating: 0, count: 32)) == nil)
        #expect(IETF.RFC.`7748`.X25519.sharedSecret(privateKey: privateKey, publicKey: [1] + [UInt8](repeating: 0, count: 31)) == nil)
    }

    @Test
    func `a u-coordinate of p or more is reduced and its top bit masked`() {
        let scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        let pPlus9 = hex("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        var nineWithTopBit = IETF.RFC.`7748`.X25519.base
        nineWithTopBit[31] |= 0x80
        let expected = IETF.RFC.`7748`.X25519.multiply(scalar, IETF.RFC.`7748`.X25519.base)
        #expect(IETF.RFC.`7748`.X25519.multiply(scalar, pPlus9) == expected)
        #expect(IETF.RFC.`7748`.X25519.multiply(scalar, nineWithTopBit) == expected)
    }
}

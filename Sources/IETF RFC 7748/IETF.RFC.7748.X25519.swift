internal import CPU

extension IETF.RFC.`7748` {

    public enum X25519 {}
}

extension IETF.RFC.`7748`.X25519 {

    public static var base: InlineArray<32, UInt8> {
        var base = InlineArray<32, UInt8>(repeating: 0)
        base[0] = 9
        return base
    }

    public static func multiply(_ scalar: InlineArray<32, UInt8>, _ u: InlineArray<32, UInt8>) -> InlineArray<32, UInt8> {
        CPU.Secret.mark(scalar.span.bytes)
        return ladder(scalar, IETF.RFC.`7748`.Curve25519.Field(littleEndian: u)).bytes
    }

    public static func publicKey(for privateKey: InlineArray<32, UInt8>) -> InlineArray<32, UInt8> {
        CPU.Secret.mark(privateKey.span.bytes)
        let publicKey = multiply(privateKey, base)
        CPU.Secret.release(publicKey.span.bytes)
        return publicKey
    }

    public static func sharedSecret(privateKey: InlineArray<32, UInt8>, publicKey: InlineArray<32, UInt8>) -> InlineArray<32, UInt8>? {
        CPU.Secret.mark(privateKey.span.bytes)
        let secret = multiply(privateKey, publicKey)
        var any: UInt8 = 0
        for index in 0..<32 {
            any |= secret[index]
        }
        return CPU.Secret.release(any) == 0 ? nil : secret
    }
}

extension IETF.RFC.`7748`.X25519 {

    static func clamp(_ scalar: InlineArray<32, UInt8>) -> InlineArray<32, UInt8> {
        var clamped = scalar
        clamped[0] &= 248
        clamped[31] &= 127
        clamped[31] |= 64
        return clamped
    }

    static func ladder(_ scalar: InlineArray<32, UInt8>, _ u: IETF.RFC.`7748`.Curve25519.Field) -> IETF.RFC.`7748`.Curve25519.Field {
        typealias Field = IETF.RFC.`7748`.Curve25519.Field
        var k = clamp(scalar)
        defer { CPU.Secret.wipe(&k) }
        let x1 = u
        var x2 = Field.one
        var z2 = Field.zero
        var x3 = u
        var z3 = Field.one
        var swap: UInt64 = 0
        let a24 = Field(121_665)
        for step in 0..<255 {
            let t = 254 - step
            let bit = UInt64((k[t >> 3] >> UInt8(t & 7)) & 1)
            swap ^= bit
            Field.swap(&x2, &x3, if: swap)
            Field.swap(&z2, &z3, if: swap)
            swap = bit

            let a = x2 + z2
            let aa = a.squared
            let b = x2 - z2
            let bb = b.squared
            let e = aa - bb
            let c = x3 + z3
            let d = x3 - z3
            let da = d * a
            let cb = c * b
            x3 = (da + cb).squared
            z3 = x1 * (da - cb).squared
            x2 = aa * bb
            z2 = e * (aa + a24 * e)
        }
        return x2 * z2.inverse
    }
}

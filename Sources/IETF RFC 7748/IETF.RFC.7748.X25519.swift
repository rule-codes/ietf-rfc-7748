internal import CPU

extension IETF.RFC.`7748` {

    public enum X25519 {}
}

extension IETF.RFC.`7748`.X25519 {

    public static let length = 32

    public static let base: [UInt8] = [9] + [UInt8](repeating: 0, count: 31)

    public static func multiply(_ scalar: [UInt8], _ u: [UInt8]) -> [UInt8] {
        precondition(scalar.count == length && u.count == length)
        CPU.Secret.mark(scalar.span.bytes)
        var encoded = InlineArray<32, UInt8>(repeating: 0)
        for index in 0..<32 {
            encoded[index] = u[index]
        }
        let product = ladder(clamp(scalar), IETF.RFC.`7748`.Curve25519.Field(littleEndian: encoded)).bytes
        var result: [UInt8] = []
        result.reserveCapacity(length)
        for index in 0..<32 {
            result.append(product[index])
        }
        return result
    }

    public static func publicKey(for privateKey: [UInt8]) -> [UInt8] {
        CPU.Secret.mark(privateKey.span.bytes)
        let publicKey = multiply(privateKey, base)
        CPU.Secret.release(publicKey.span.bytes)
        return publicKey
    }

    public static func sharedSecret(privateKey: [UInt8], publicKey: [UInt8]) -> [UInt8]? {
        CPU.Secret.mark(privateKey.span.bytes)
        let secret = multiply(privateKey, publicKey)
        var any: UInt8 = 0
        for byte in secret {
            any |= byte
        }
        return CPU.Secret.release(any) == 0 ? nil : secret
    }
}

extension IETF.RFC.`7748`.X25519 {

    static func clamp(_ scalar: [UInt8]) -> [UInt8] {
        var clamped = scalar
        clamped[0] &= 248
        clamped[31] &= 127
        clamped[31] |= 64
        return clamped
    }

    static func ladder(_ k: [UInt8], _ u: IETF.RFC.`7748`.Curve25519.Field) -> IETF.RFC.`7748`.Curve25519.Field {
        typealias Field = IETF.RFC.`7748`.Curve25519.Field
        let x1 = u
        var x2 = Field.one
        var z2 = Field.zero
        var x3 = u
        var z3 = Field.one
        var swap: UInt64 = 0
        let a24 = Field(121_665)
        for t in stride(from: 254, through: 0, by: -1) {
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
        Field.swap(&x2, &x3, if: swap)
        Field.swap(&z2, &z3, if: swap)
        return x2 * z2.inverse
    }
}

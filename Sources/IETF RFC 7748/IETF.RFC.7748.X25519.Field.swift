extension IETF.RFC.`7748`.X25519 {

    struct Field: Sendable {

        var l0: UInt64
        var l1: UInt64
        var l2: UInt64
        var l3: UInt64
        var l4: UInt64

        init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64, _ l4: UInt64) {
            self.l0 = l0
            self.l1 = l1
            self.l2 = l2
            self.l3 = l3
            self.l4 = l4
        }
    }
}

extension IETF.RFC.`7748`.X25519.Field {

    static let mask: UInt64 = (1 << 51) - 1

    static let zero = Self(0, 0, 0, 0, 0)

    static let one = Self(1, 0, 0, 0, 0)

    init(_ bytes: [UInt8]) {
        func word(_ offset: Int) -> UInt64 {
            var value: UInt64 = 0
            for index in 0..<8 {
                value |= UInt64(bytes[offset + index]) << UInt64(8 * index)
            }
            return value
        }
        let w0 = word(0)
        let w1 = word(8)
        let w2 = word(16)
        let w3 = word(24)
        self.init(
            w0 & Self.mask,
            (w0 >> 51 | w1 << 13) & Self.mask,
            (w1 >> 38 | w2 << 26) & Self.mask,
            (w2 >> 25 | w3 << 39) & Self.mask,
            (w3 >> 12) & Self.mask
        )
    }

    var bytes: [UInt8] {
        var h = carried
        var q = (h.l0 &+ 19) >> 51
        q = (h.l1 &+ q) >> 51
        q = (h.l2 &+ q) >> 51
        q = (h.l3 &+ q) >> 51
        q = (h.l4 &+ q) >> 51
        h.l0 &+= 19 &* q
        h.l1 &+= h.l0 >> 51
        h.l0 &= Self.mask
        h.l2 &+= h.l1 >> 51
        h.l1 &= Self.mask
        h.l3 &+= h.l2 >> 51
        h.l2 &= Self.mask
        h.l4 &+= h.l3 >> 51
        h.l3 &= Self.mask
        h.l4 &= Self.mask
        let words = [
            h.l0 | h.l1 << 51,
            h.l1 >> 13 | h.l2 << 38,
            h.l2 >> 26 | h.l3 << 25,
            h.l3 >> 39 | h.l4 << 12,
        ]
        var result: [UInt8] = []
        result.reserveCapacity(32)
        for word in words {
            for index in 0..<8 {
                result.append(UInt8(truncatingIfNeeded: word >> UInt64(8 * index)))
            }
        }
        return result
    }

    var carried: Self {
        var h = self
        h.l1 &+= h.l0 >> 51
        h.l0 &= Self.mask
        h.l2 &+= h.l1 >> 51
        h.l1 &= Self.mask
        h.l3 &+= h.l2 >> 51
        h.l2 &= Self.mask
        h.l4 &+= h.l3 >> 51
        h.l3 &= Self.mask
        h.l0 &+= 19 &* (h.l4 >> 51)
        h.l4 &= Self.mask
        h.l1 &+= h.l0 >> 51
        h.l0 &= Self.mask
        return h
    }

    static func swap(_ a: inout Self, _ b: inout Self, if condition: UInt64) {
        let mask = 0 &- condition
        var t = mask & (a.l0 ^ b.l0)
        a.l0 ^= t
        b.l0 ^= t
        t = mask & (a.l1 ^ b.l1)
        a.l1 ^= t
        b.l1 ^= t
        t = mask & (a.l2 ^ b.l2)
        a.l2 ^= t
        b.l2 ^= t
        t = mask & (a.l3 ^ b.l3)
        a.l3 ^= t
        b.l3 ^= t
        t = mask & (a.l4 ^ b.l4)
        a.l4 ^= t
        b.l4 ^= t
    }

    static func + (a: Self, b: Self) -> Self {
        Self(a.l0 &+ b.l0, a.l1 &+ b.l1, a.l2 &+ b.l2, a.l3 &+ b.l3, a.l4 &+ b.l4).carried
    }

    static func - (a: Self, b: Self) -> Self {
        let low: UInt64 = 0x1F_FFFF_FFFF_FFB4
        let high: UInt64 = 0x1F_FFFF_FFFF_FFFC
        return Self(
            a.l0 &+ low &- b.l0,
            a.l1 &+ high &- b.l1,
            a.l2 &+ high &- b.l2,
            a.l3 &+ high &- b.l3,
            a.l4 &+ high &- b.l4
        ).carried
    }

    static func * (a: Self, b: Self) -> Self {
        let a0 = UInt128(a.l0)
        let a1 = UInt128(a.l1)
        let a2 = UInt128(a.l2)
        let a3 = UInt128(a.l3)
        let a4 = UInt128(a.l4)
        let b0 = UInt128(b.l0)
        let b1 = UInt128(b.l1)
        let b2 = UInt128(b.l2)
        let b3 = UInt128(b.l3)
        let b4 = UInt128(b.l4)
        let b1x19 = b1 &* 19
        let b2x19 = b2 &* 19
        let b3x19 = b3 &* 19
        let b4x19 = b4 &* 19
        let r0 = a0 &* b0 &+ a1 &* b4x19 &+ a2 &* b3x19 &+ a3 &* b2x19 &+ a4 &* b1x19
        let r1 = a0 &* b1 &+ a1 &* b0 &+ a2 &* b4x19 &+ a3 &* b3x19 &+ a4 &* b2x19
        let r2 = a0 &* b2 &+ a1 &* b1 &+ a2 &* b0 &+ a3 &* b4x19 &+ a4 &* b3x19
        let r3 = a0 &* b3 &+ a1 &* b2 &+ a2 &* b1 &+ a3 &* b0 &+ a4 &* b4x19
        let r4 = a0 &* b4 &+ a1 &* b3 &+ a2 &* b2 &+ a3 &* b1 &+ a4 &* b0
        return reduce(r0, r1, r2, r3, r4)
    }

    static func reduce(_ r0: UInt128, _ r1: UInt128, _ r2: UInt128, _ r3: UInt128, _ r4: UInt128) -> Self {
        let mask = UInt128(Self.mask)
        var c = r0 >> 51
        let r1 = r1 &+ c
        c = r1 >> 51
        let r2 = r2 &+ c
        c = r2 >> 51
        let r3 = r3 &+ c
        c = r3 >> 51
        let r4 = r4 &+ c
        c = r4 >> 51
        let r0 = (r0 & mask) &+ c &* 19
        return Self(
            UInt64(truncatingIfNeeded: r0),
            UInt64(truncatingIfNeeded: r1 & mask),
            UInt64(truncatingIfNeeded: r2 & mask),
            UInt64(truncatingIfNeeded: r3 & mask),
            UInt64(truncatingIfNeeded: r4 & mask)
        ).carried
    }

    var squared: Self {
        self * self
    }

    var times121665: Self {
        let k: UInt128 = 121_665
        return Self.reduce(UInt128(l0) &* k, UInt128(l1) &* k, UInt128(l2) &* k, UInt128(l3) &* k, UInt128(l4) &* k)
    }

    func squared(_ times: Int) -> Self {
        var result = self
        for _ in 0..<times {
            result = result.squared
        }
        return result
    }

    var inverse: Self {
        let z2 = squared
        let z9 = z2.squared(2) * self
        let z11 = z9 * z2
        let z2_5_0 = z11.squared * z9
        let z2_10_0 = z2_5_0.squared(5) * z2_5_0
        let z2_20_0 = z2_10_0.squared(10) * z2_10_0
        let z2_40_0 = z2_20_0.squared(20) * z2_20_0
        let z2_50_0 = z2_40_0.squared(10) * z2_10_0
        let z2_100_0 = z2_50_0.squared(50) * z2_50_0
        let z2_200_0 = z2_100_0.squared(100) * z2_100_0
        let z2_250_0 = z2_200_0.squared(50) * z2_50_0
        return z2_250_0.squared(5) * z11
    }
}

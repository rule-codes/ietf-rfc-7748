extension IETF.RFC.`7748`.Curve25519 {

    @frozen public struct Field {

        @usableFromInline var l0: UInt64
        @usableFromInline var l1: UInt64
        @usableFromInline var l2: UInt64
        @usableFromInline var l3: UInt64
        @usableFromInline var l4: UInt64

        @inlinable init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64, _ l4: UInt64) {
            self.l0 = l0
            self.l1 = l1
            self.l2 = l2
            self.l3 = l3
            self.l4 = l4
        }
    }
}

extension IETF.RFC.`7748`.Curve25519.Field {

    @inlinable static var mask: UInt64 { 0x7_FFFF_FFFF_FFFF }

    public static let zero = Self(0, 0, 0, 0, 0)

    public static let one = Self(1, 0, 0, 0, 0)

    public init(_ value: UInt32) {
        self.init(UInt64(value), 0, 0, 0, 0)
    }

    public init(littleEndian bytes: InlineArray<32, UInt8>) {
        var w0: UInt64 = 0
        var w1: UInt64 = 0
        var w2: UInt64 = 0
        var w3: UInt64 = 0
        for index in 0..<8 {
            let shift = UInt64(8 * index)
            w0 |= UInt64(bytes[index]) << shift
            w1 |= UInt64(bytes[8 + index]) << shift
            w2 |= UInt64(bytes[16 + index]) << shift
            w3 |= UInt64(bytes[24 + index]) << shift
        }
        self.init(
            w0 & Self.mask,
            (w0 >> 51 | w1 << 13) & Self.mask,
            (w1 >> 38 | w2 << 26) & Self.mask,
            (w2 >> 25 | w3 << 39) & Self.mask,
            (w3 >> 12) & Self.mask
        )
    }

    public var bytes: InlineArray<32, UInt8> {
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
        let words: InlineArray<4, UInt64> = [
            h.l0 | h.l1 << 51,
            h.l1 >> 13 | h.l2 << 38,
            h.l2 >> 26 | h.l3 << 25,
            h.l3 >> 39 | h.l4 << 12,
        ]
        var bytes = InlineArray<32, UInt8>(repeating: 0)
        for index in 0..<32 {
            bytes[index] = UInt8(truncatingIfNeeded: words[index >> 3] >> UInt64(8 * (index & 7)))
        }
        return bytes
    }

    public var isNegative: Bool { bytes[0] & 1 == 1 }

    @inlinable var carried: Self {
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

    @inlinable public static func swap(_ a: inout Self, _ b: inout Self, if condition: UInt64) {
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

    @inlinable public static func + (a: Self, b: Self) -> Self {
        Self(a.l0 &+ b.l0, a.l1 &+ b.l1, a.l2 &+ b.l2, a.l3 &+ b.l3, a.l4 &+ b.l4).carried
    }

    @inlinable public static func - (a: Self, b: Self) -> Self {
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

    @inlinable public static prefix func - (value: Self) -> Self {
        zero - value
    }

    @inlinable public static func * (a: Self, b: Self) -> Self {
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

    @inlinable public static func *= (lhs: inout Self, rhs: Self) {
        lhs = lhs * rhs
    }

    @inlinable static func reduce(_ r0: UInt128, _ r1: UInt128, _ r2: UInt128, _ r3: UInt128, _ r4: UInt128) -> Self {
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

    @inlinable public var squared: Self {
        self * self
    }

    func squared(_ times: Int) -> Self {
        var result = self
        for _ in 0..<times {
            result = result.squared
        }
        return result
    }

    private var chain: (eleventh: Self, ones: Self) {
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
        return (z11, z2_250_0)
    }

    public var inverse: Self {
        let (eleventh, ones) = chain
        return ones.squared(5) * eleventh
    }

    public var root: Self {
        chain.ones.squared(2) * self
    }
}

extension IETF.RFC.`7748`.Curve25519.Field: Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        let left = lhs.bytes
        let right = rhs.bytes
        var difference: UInt8 = 0
        for index in 0..<32 {
            difference |= left[index] ^ right[index]
        }
        return difference == 0
    }

    public func hash(into hasher: inout Hasher) {
        let bytes = bytes
        for index in 0..<32 {
            hasher.combine(bytes[index])
        }
    }
}

import IETF_RFC_7748
import Testing

@Suite struct `IETF.RFC.7748.Curve25519.Field Tests` {

    typealias Field = IETF.RFC.`7748`.Curve25519.Field

    @Test
    func `an element times its inverse is one`() {
        #expect(Field(9) * Field(9).inverse == .one)
        #expect(Field.zero.inverse == .zero)
    }

    @Test
    func `multiplying in place gives the product`() {
        var element = Field(3)
        element *= Field(5)
        #expect(element == Field(15))
    }

    @Test
    func `the root gives a square root of minus one`() {
        let two = Field(2)
        let i = two.root.squared * two
        #expect(i.squared == -.one)
        #expect(i.squared != .one)
    }

    @Test
    func `an encoding of p or more is reduced`() {
        var bytes = InlineArray<32, UInt8>(repeating: 0xFF)
        bytes[0] = 0xEE
        bytes[31] = 0x7F
        let element = Field(littleEndian: bytes)
        #expect(element == .one)
        #expect(element.isNegative)
        #expect(element.hashValue == Field.one.hashValue)
    }

    @Test
    func `an encoding below p is written back unchanged, whichever byte is set`() {
        for index in 0..<32 {
            for value: UInt8 in [0x01, 0x40] {
                var bytes = InlineArray<32, UInt8>(repeating: 0)
                bytes[index] = value
                #expect(octets(Field(littleEndian: bytes).bytes) == octets(bytes))
            }
        }
    }
}

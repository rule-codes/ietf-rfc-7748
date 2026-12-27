func hex(_ string: String) -> [UInt8] {
    let digits = Array(string.utf8)
    precondition(digits.count.isMultiple(of: 2))
    func value(_ digit: UInt8) -> UInt8 {
        switch digit {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): digit - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): digit - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): digit - UInt8(ascii: "A") + 10
        default: preconditionFailure("not a hexadecimal digit")
        }
    }
    return stride(from: 0, to: digits.count, by: 2).map { value(digits[$0]) << 4 | value(digits[$0 + 1]) }
}

func key(_ string: String) -> InlineArray<32, UInt8> {
    let octets = hex(string)
    precondition(octets.count == 32)
    return InlineArray { octets[$0] }
}

func octets(_ bytes: InlineArray<32, UInt8>) -> [UInt8] {
    bytes.indices.map { bytes[$0] }
}

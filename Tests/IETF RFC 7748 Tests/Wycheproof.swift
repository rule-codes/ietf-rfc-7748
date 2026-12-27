import Testing

enum Wycheproof {

    static let repository = "https://github.com/C2SP/wycheproof"
    static let commit = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
    static let licence = "Apache-2.0, a copy in Fixtures/Wycheproof LICENSE"

    struct Test: Sendable, CustomTestStringConvertible {
        let id: Int
        let comment: String
        let publicKey: String
        let privateKey: String
        let shared: String

        var testDescription: String { "\(id): \(comment)" }
    }
}

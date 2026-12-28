import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    struct Agreement: Sendable, CustomTestStringConvertible {
        let id: Int
        let privateServer: String
        let publicServer: String
        let privateIut: String
        let publicIut: String
        let shared: String

        var testDescription: String { "\(id)" }
    }

    struct Pair: Sendable, CustomTestStringConvertible {
        let id: Int
        let privateKey: String
        let publicKey: String

        var testDescription: String { "\(id)" }
    }

    struct Verification: Sendable, CustomTestStringConvertible {
        let id: Int
        let reason: String
        let privateKey: String
        let publicKey: String
        let passes: Bool

        var testDescription: String { "\(id): \(reason)" }
    }
}

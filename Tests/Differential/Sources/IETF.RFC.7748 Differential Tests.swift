import Byte
import Cardinal
import Foundation
import IETF_RFC_7748
import Test_Differential
import Testing

@Suite(.timeLimit(.minutes(120)))
struct `IETF.RFC.7748 Differential Tests` {
    static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

    static let seed =
        ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
        ?? .random(in: .min ... .max)

    static let shards: UInt = 8

    static func property(_ name: String, shard: UInt) -> Test::Test.Property {
        let count = (Self.count + Self.shards - 1) / Self.shards
        let seed = Self.seed &+ UInt64(shard)
        print("\(name): \(count) inputs, shard \(shard) of \(Self.shards), seed \(Self.seed)")
        return Test::Test.Property(count: Cardinal(count), seed: seed)
    }

    static func array(_ bytes: ArraySlice<Byte>) -> InlineArray<32, UInt8> {
        var result = InlineArray<32, UInt8>(repeating: 0)
        for (index, byte) in bytes.enumerated() { result[index] = byte.bitPattern }
        return result
    }

    static func bytes(_ array: InlineArray<32, UInt8>) -> [Byte] {
        array.indices.map { Byte(bitPattern: array[$0]) }
    }

    @Test(arguments: 0..<shards)
    func `X25519 public keys are libcrypto's`(shard: UInt) throws {
        let reference = try Test::Test.Differential.Libcrypto.X25519()
        try Test::Test.Differential.check(
            Self.property("X25519 public key", shard: shard),
            on: Test::Test.Differential.inputs(length: 32)
        ) { input in
            Self.bytes(IETF.RFC.`7748`.X25519.publicKey(for: Self.array(input[...])))
        } against: { (input: [Byte]) throws(Test::Test.Differential.Libcrypto.Error) in
            try reference.`public`(of: input)
        }
    }

    @Test(arguments: 0..<shards)
    func `X25519 shared secrets are libcrypto's`(shard: UInt) throws {
        let reference = try Test::Test.Differential.Libcrypto.X25519()
        try Test::Test.Differential.check(
            Self.property("X25519 shared secret", shard: shard),
            on: Test::Test.Differential.inputs(length: 64)
        ) { input in
            let secret = IETF.RFC.`7748`.X25519.sharedSecret(
                privateKey: Self.array(input[..<32]),
                publicKey: Self.array(input[32...])
            )
            return secret.map(Self.bytes) ?? []
        } against: { (input: [Byte]) throws(Test::Test.Differential.Libcrypto.Error) in
            try reference.secret(of: Array(input[..<32]), with: Array(input[32...])) ?? []
        }
    }
}

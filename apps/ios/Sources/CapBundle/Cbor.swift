// #1663: the little CBOR that CTAP2 and WebAuthn need (RFC 8949), for the app's own CTAP2 client (Ctap2.swift)
// and the passkey provider (Passkey.swift). Encoding is CTAP2 canonical: map keys sorted by their encoded
// bytes, shortest first (CTAP2 §8 "Message Encoding"). Decoding reads what an authenticator sends.
import Foundation

public indirect enum Cbor: Equatable {
    case uint(UInt64)
    case nint(UInt64) // the value is -1 - n
    case bytes(Data)
    case text(String)
    case array([Cbor])
    case map([(Cbor, Cbor)])
    case bool(Bool)
    case null

    public static func int(_ v: Int) -> Cbor { v >= 0 ? .uint(UInt64(v)) : .nint(UInt64(-1 - v)) }

    public static func == (a: Cbor, b: Cbor) -> Bool { a.encoded == b.encoded }

    public struct Bad: Error, CustomStringConvertible {
        public let description: String
        init(_ d: String) { description = d }
    }

    // ---------- encoding ----------

    public var encoded: Data {
        var o = Data()
        write(&o)
        return o
    }

    private static func head(_ o: inout Data, _ major: UInt8, _ v: UInt64) {
        let m = major << 5
        switch v {
        case 0..<24: o.append(m | UInt8(v))
        case 24..<0x100: o.append(m | 24); o.append(UInt8(v))
        case 0x100..<0x10000: o.append(m | 25); o.append(UInt8(v >> 8)); o.append(UInt8(v & 0xff))
        case 0x10000..<0x1_0000_0000: o.append(m | 26); for s in stride(from: 24, through: 0, by: -8) { o.append(UInt8((v >> UInt64(s)) & 0xff)) }
        default: o.append(m | 27); for s in stride(from: 56, through: 0, by: -8) { o.append(UInt8((v >> UInt64(s)) & 0xff)) }
        }
    }

    private func write(_ o: inout Data) {
        switch self {
        case .uint(let v): Self.head(&o, 0, v)
        case .nint(let v): Self.head(&o, 1, v)
        case .bytes(let b): Self.head(&o, 2, UInt64(b.count)); o.append(b)
        case .text(let t): let b = Data(t.utf8); Self.head(&o, 3, UInt64(b.count)); o.append(b)
        case .array(let a): Self.head(&o, 4, UInt64(a.count)); for x in a { x.write(&o) }
        case .map(let m):
            Self.head(&o, 5, UInt64(m.count))
            let sorted = m.map { ($0.0.encoded, $0.1) }.sorted { a, b in
                a.0.count != b.0.count ? a.0.count < b.0.count : a.0.lexicographicallyPrecedes(b.0)
            }
            for (k, v) in sorted { o.append(k); v.write(&o) }
        case .bool(let b): o.append(b ? 0xf5 : 0xf4)
        case .null: o.append(0xf6)
        }
    }

    // ---------- decoding ----------

    /// One item from the start of `data`; `rest` is how many bytes were used.
    public static func decode(_ data: Data) throws -> Cbor {
        var r = Reader(Array(data))
        let v = try r.item(depth: 0)
        return v
    }

    /// One item and how many bytes it took (authenticator data has CBOR followed by more CBOR).
    public static func decodePrefix(_ data: Data) throws -> (Cbor, Int) {
        var r = Reader(Array(data))
        let v = try r.item(depth: 0)
        return (v, r.at)
    }

    struct Reader {
        let b: [UInt8]
        var at = 0
        init(_ b: [UInt8]) { self.b = b }

        mutating func byte() throws -> UInt8 {
            guard at < b.count else { throw Bad("CBOR: cut short") }
            defer { at += 1 }
            return b[at]
        }

        mutating func take(_ n: UInt64) throws -> Data {
            guard n <= UInt64(b.count - at) else { throw Bad("CBOR: cut short") }
            defer { at += Int(n) }
            return Data(b[at..<(at + Int(n))])
        }

        mutating func arg(_ info: UInt8) throws -> UInt64 {
            switch info {
            case 0..<24: return UInt64(info)
            case 24: return UInt64(try byte())
            case 25, 26, 27:
                let n = info == 25 ? 2 : info == 26 ? 4 : 8
                var v: UInt64 = 0
                for _ in 0..<n { v = (v << 8) | UInt64(try byte()) }
                return v
            default: throw Bad("CBOR: indefinite lengths are not used by CTAP2")
            }
        }

        mutating func item(depth: Int) throws -> Cbor {
            guard depth < 16 else { throw Bad("CBOR: nested too deep") }
            let h = try byte()
            let major = h >> 5, info = h & 0x1f
            switch major {
            case 0: return .uint(try arg(info))
            case 1: return .nint(try arg(info))
            case 2: return .bytes(try take(try arg(info)))
            case 3:
                guard let s = String(data: try take(try arg(info)), encoding: .utf8) else { throw Bad("CBOR: text is not UTF-8") }
                return .text(s)
            case 4:
                let n = try arg(info)
                guard n <= UInt64(b.count) else { throw Bad("CBOR: cut short") }
                var a: [Cbor] = []
                for _ in 0..<n { a.append(try item(depth: depth + 1)) }
                return .array(a)
            case 5:
                let n = try arg(info)
                guard n <= UInt64(b.count) else { throw Bad("CBOR: cut short") }
                var m: [(Cbor, Cbor)] = []
                for _ in 0..<n { m.append((try item(depth: depth + 1), try item(depth: depth + 1))) }
                return .map(m)
            case 7:
                switch info {
                case 20: return .bool(false)
                case 21: return .bool(true)
                case 22, 23: return .null
                default: throw Bad("CBOR: floats are not used by CTAP2")
                }
            default: throw Bad("CBOR: tags are not used by CTAP2")
            }
        }
    }

    // ---------- reading ----------

    public subscript(key: Int) -> Cbor? { self[.int(key)] }
    public subscript(key: String) -> Cbor? { self[.text(key)] }
    public subscript(key: Cbor) -> Cbor? {
        guard case .map(let m) = self else { return nil }
        return m.first { $0.0 == key }?.1
    }

    public var data: Data? { if case .bytes(let d) = self { return d }; return nil }
    public var string: String? { if case .text(let s) = self { return s }; return nil }
    public var bool: Bool? { if case .bool(let b) = self { return b }; return nil }
    public var array: [Cbor]? { if case .array(let a) = self { return a }; return nil }
    public var int: Int? {
        switch self {
        case .uint(let v): return v <= UInt64(Int.max) ? Int(v) : nil
        case .nint(let v): return v < UInt64(Int.max) ? -1 - Int(v) : nil
        default: return nil
        }
    }
}

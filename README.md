# 0x307 examples

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

Runnable reference implementations for the 0x307 post-quantum crates. Every
example in this repository is compiled and executed by CI on every push — if
a published release breaks one, the build goes red before a reader finds out.

Each example pins the exact version `cargo add` gives you today. Nothing here
depends on an unreleased branch, a private crate, or a local path.

```bash
git clone https://github.com/0x307/examples
cd examples
cargo run -p ex01-pqc-digital-signatures
```

## The examples

| | Crate | What it shows |
| :-- | :-- | :-- |
| [01](01-pqc-digital-signatures) | `pqc-sig` | ML-DSA-65 (FIPS 204) sign and verify, context-bound signatures, W3C Multikey encoding |
| [02](02-pqc-key-exchange) | `pqc-kem` | ML-KEM-768 (FIPS 203) encapsulation, and hybrid X25519 + ML-KEM for migration |
| [03](03-anonymous-agent-identity) | `aethel-sdk` | Per-context identity projection — unlinkable identifiers instead of one static DID |
| [04](04-x402-vault-micropayments) | `aethel-vault` | Policy-gated EIP-3009 / x402 USDC authorization with a real `k256` signer |
| [05](05-x402-seller-identity) | `aethel-auth` | An x402-axum seller that checks the agent's delegation from its owner, and refuses before it serves or charges |
| [06](06-seller-starter) | `@0x307/aethel-verify` | A Cloudflare Worker seller that checks agents with Aethel Verify and pays per check (Base Sepolia testnet) |
| [07](07-pqc-encrypted-objects) | `pqc-qobj` | Seal bytes into a QOBJ container for an ML-KEM-1024 recipient; a wrong path or wrong key does not open it |
| [08](08-atomic-checkpoint-store) | `witan-store` | A checkpoint and its records commit atomically; a commit against a stale revision is refused |

## What these crates are and are not

**Not independently audited.** These crates implement NIST-standardized
algorithms and are covered by known-answer tests against NIST ACVP vectors,
but no third party has audited them. Treat them accordingly.

**FN-DSA (FIPS 206) is a draft standard** and is off by default in `pqc-sig`.
Its Multikey codes are private-use and will not be understood by generic
decoders. Do not use it as an interop default.

**`aethel-vault` contains no ECDSA code.** It builds the EIP-712 digest and
enforces your spend policy; you supply the secp256k1 signer. Example 04
implements one with `k256` so it actually runs.

**Keep `aethel-core`, `aethel-vault` and `aethel-auth` in step.** `Identity`
crosses between them, so they must share one `aethel-core`: today that is
`aethel-core 0.8` with `aethel-vault 0.4` and `aethel-auth 0.5`.

## Links

* Crates: [pqc-sig](https://crates.io/crates/pqc-sig) ·
  [pqc-kem](https://crates.io/crates/pqc-kem) ·
  [aethel-core](https://crates.io/crates/aethel-core) ·
  [aethel-sdk](https://crates.io/crates/aethel-sdk) ·
  [aethel-vault](https://crates.io/crates/aethel-vault) ·
  [aethel-auth](https://crates.io/crates/aethel-auth) ·
  [pqc-qobj](https://crates.io/crates/pqc-qobj) ·
  [witan-store](https://crates.io/crates/witan-store) ·
  [pqc-privacy](https://crates.io/crates/pqc-privacy) ·
  [all 20 crates](https://0x307.com/crates)
* API docs: [docs.rs/pqc-sig](https://docs.rs/pqc-sig) ·
  [docs.rs/pqc-kem](https://docs.rs/pqc-kem) ·
  [docs.rs/aethel-sdk](https://docs.rs/aethel-sdk) ·
  [docs.rs/aethel-vault](https://docs.rs/aethel-vault) ·
  [docs.rs/aethel-auth](https://docs.rs/aethel-auth) ·
  [docs.rs/pqc-qobj](https://docs.rs/pqc-qobj) ·
  [docs.rs/witan-store](https://docs.rs/witan-store)
* Questions, bugs, or something that does not run: open an issue, or
  hello@0x307.com

## License

MIT OR Apache-2.0, matching the crates themselves.

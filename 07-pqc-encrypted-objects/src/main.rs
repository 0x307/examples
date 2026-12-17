//! Seal bytes into a QOBJ container for an ML-KEM-1024 recipient, open it again,
//! and show that the object path is bound into the container.

use pqc_kem::fips203::MlKem1024Keypair;
use pqc_qobj::{open_bytes, seal_bytes, QobjConfig};
use rand::rngs::OsRng;

fn main() {
    let recipient = MlKem1024Keypair::generate(&mut OsRng).expect("keygen");
    let config = QobjConfig::default();

    let path = "reports/2026/q4.csv";
    let plaintext = b"region,revenue\nwest,1200\neast,980\n".repeat(200);

    let (header, sealed) =
        seal_bytes(&recipient.public_key(), path, &plaintext, &config).expect("seal");
    println!(
        "sealed {} bytes into {} bytes (QOBJ v{}, block size {})",
        plaintext.len(),
        sealed.len(),
        header.version,
        header.block_size
    );

    let (_, opened) = open_bytes(&recipient, path, &sealed).expect("open");
    assert_eq!(opened.as_slice(), plaintext.as_slice());
    println!("opened at {path}: plaintext matches");

    // The path is committed in the header, so a container moved to another
    // path does not open.
    let moved = open_bytes(&recipient, "reports/2026/q3.csv", &sealed);
    assert!(moved.is_err());
    println!("opened at a different path: refused");

    // Another recipient's key does not open it either.
    let stranger = MlKem1024Keypair::generate(&mut OsRng).expect("keygen");
    assert!(open_bytes(&stranger, path, &sealed).is_err());
    println!("opened with another key: refused");
}

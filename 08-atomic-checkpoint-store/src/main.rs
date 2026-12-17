//! A checkpoint and its records advance together, and a commit against a stale
//! revision is refused instead of overwriting newer state.

use witan_store::{Checkpoint, Error, MemoryStore, Store, Writes};

fn main() {
    let mut store = MemoryStore::default();
    store
        .initialize(&Checkpoint {
            revision: 0,
            metadata: b"genesis".to_vec(),
            records: Default::default(),
        })
        .expect("initialize");

    let mut writes = Writes::new();
    writes.insert(b"balance/alice".to_vec(), Some(b"100".to_vec()));
    writes.insert(b"balance/bob".to_vec(), Some(b"50".to_vec()));
    let rev = store.commit(0, b"block 1", &writes).expect("commit");
    println!("committed revision {rev}");

    // A second writer that still thinks the head is revision 0 is refused.
    let mut stale = Writes::new();
    stale.insert(b"balance/alice".to_vec(), Some(b"0".to_vec()));
    match store.commit(0, b"stale", &stale) {
        Err(Error::Conflict { expected, actual }) => {
            println!("stale commit refused: expected {expected:?}, head is {actual:?}")
        }
        other => panic!("stale commit was not refused: {other:?}"),
    }

    // Delete one record and update another in a single atomic step.
    let mut next = Writes::new();
    next.insert(b"balance/bob".to_vec(), None);
    next.insert(b"balance/alice".to_vec(), Some(b"150".to_vec()));
    let rev = store.commit(rev, b"block 2", &next).expect("commit");

    let view = store.read().expect("read").expect("initialized");
    assert_eq!(view.revision, rev);
    assert_eq!(view.metadata, b"block 2");
    assert_eq!(view.records.len(), 1);
    assert_eq!(view.records[b"balance/alice".as_slice()], b"150");
    println!(
        "revision {} holds {} record(s)",
        view.revision,
        view.records.len()
    );
}

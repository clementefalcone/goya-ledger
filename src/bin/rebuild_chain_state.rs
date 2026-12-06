use rust_bc::storage::chain_state::{digest_chain_state, ChainStateEntry};
use rust_bc::storage::traits::BlockStore;
use rust_bc::storage::RocksDbBlockStore;

fn describe(entry: &ChainStateEntry) -> serde_json::Value {
    serde_json::json!({
        "column_family": entry.column_family,
        "key": String::from_utf8_lossy(&entry.key),
        "value": String::from_utf8_lossy(&entry.value),
    })
}

fn rebuild(args: &[String]) -> Result<serde_json::Value, String> {
    let [_, data_dir, discarded_path] = args else {
        return Err("usage: rebuild-chain-state <rocksdb dir> <discarded.json>".to_string());
    };
    let store = RocksDbBlockStore::new(data_dir).map_err(|e| format!("opening {data_dir}: {e}"))?;
    let tip = store
        .get_latest_height()
        .map_err(|e| format!("reading the latest height of {data_dir}: {e}"))?;
    let blocks = (1..=tip)
        .map(|height| {
            store
                .read_block(height)
                .map_err(|e| format!("reading block {height}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let before = store.chain_state_entries().map_err(|e| e.to_string())?;
    store.clear_chain_state().map_err(|e| e.to_string())?;
    for block in &blocks {
        rust_bc::mining::persist_block(&store, block)?;
    }
    let after = store.chain_state_entries().map_err(|e| e.to_string())?;
    let discarded: Vec<serde_json::Value> = before
        .iter()
        .filter(|old| {
            !after.iter().any(|new| {
                new.column_family == old.column_family
                    && new.key == old.key
                    && new.value == old.value
            })
        })
        .map(describe)
        .collect();
    std::fs::write(
        discarded_path,
        serde_json::to_vec_pretty(&discarded).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("writing {discarded_path}: {e}"))?;
    store.flush_wal().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "height": tip,
        "state_digest": digest_chain_state(&after),
        "entries": after.len(),
        "discarded": discarded.len(),
    }))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match rebuild(&args) {
        Ok(summary) => println!("{summary}"),
        Err(reason) => {
            eprintln!("rebuild-chain-state failed: {reason}");
            std::process::exit(1);
        }
    }
}

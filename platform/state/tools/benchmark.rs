#[cfg(feature = "benchmark")] use lyquor_api::store::{Key, Value};
#[cfg(feature = "benchmark")] use lyquor_db::RocksDB;
#[cfg(feature = "benchmark")] use lyquor_primitives::{blake3, hex};
#[cfg(feature = "benchmark")]
use lyquor_state::versioned::{DBVersionedStateStore, VersionedStateStore};
#[cfg(feature = "benchmark")] use rand::RngExt;
#[cfg(feature = "benchmark")] use rand_distr::Zipf;
#[cfg(feature = "benchmark")] use std::fs::File;
#[cfg(feature = "benchmark")] use std::io::{BufRead, BufReader, Write};
#[cfg(feature = "benchmark")] use std::path::Path;

#[cfg(feature = "benchmark")]
async fn benchmark_write(dbpath: &str, wlpath: &str) {
    let path = Path::new(dbpath);
    if path.exists() {
        std::fs::remove_dir_all(path).unwrap();
    }
    let db = RocksDB::new(path).unwrap();
    let store = DBVersionedStateStore::<u64, RocksDB>::new(db, 256).await.unwrap();

    let workload_buf = BufReader::new(File::open(wlpath).unwrap());
    let mut version_id = 0;
    let mut changes: Vec<(Key, Option<Value>)> = Vec::new();
    for line in workload_buf.lines() {
        let l = line.unwrap();
        let strs: Vec<&str> = l.split_whitespace().collect();
        let op = strs[0];
        match op {
            "put" => {
                let key: Key = strs[1].as_bytes().into();
                let value: Option<Value> = if strs.len() > 2 {
                    Some(strs[2].as_bytes().to_vec().into())
                } else {
                    None
                };
                changes.push((key.clone(), value));
            }
            "commit" => {
                let base = if version_id == 0 { None } else { Some(version_id - 1) };
                store
                    .atomic_write(base.as_ref(), &version_id, Box::new(changes.clone().into_iter()))
                    .await
                    .unwrap();
                version_id += 1;
                changes.clear();
            }
            _ => {}
        }
    }

    let stats = store.take_stats().await;
    let trpt_put = stats.op_put as f64 / stats.t_put;
    println!("op_put: {}", stats.op_put);
    println!("num_nodes: {}", stats.num_nodes);
    println!("t_put: {}", stats.t_put);
    println!("\tt_insert: {}", stats.t_insert);
    println!("\tt_flush: {}", stats.t_flush);
    println!("trpt_put: {:.03}", trpt_put);
}

#[cfg(feature = "benchmark")]
fn generate_zipfian_workload(
    wlpath: &str, n_batches: usize, batch_size: usize, n_keys: usize, val_size: usize, alpha: f64,
) {
    let mut rng = rand::rng();
    let zipf = Zipf::new(n_keys as f64, alpha).unwrap();
    let mut wlfile = File::create(wlpath).unwrap();
    wlfile.set_len(0).unwrap();
    for _ in 0..n_batches {
        for _ in 0..batch_size {
            let key_num = rng.sample(zipf) as usize;
            let key = blake3::hash(&key_num.to_le_bytes());
            let value = (0..val_size).map(|_| rand::random::<u8>()).collect::<Vec<u8>>();
            wlfile
                .write_all(format!("put {} {}\n", hex::encode(key.as_bytes()), hex::encode(value)).as_bytes())
                .unwrap();
        }
        wlfile.write_all(b"commit\n").unwrap();
    }
}

fn help() {
    println!("Usage: benchmark write <dbpath> <wlpath>");
    println!("       benchmark generate <wlpath> <n_batches> <batch_size> <n_keys> <val_size> <alpha>");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        help();
        return;
    }
    let _op = &args[1];

    #[cfg(feature = "benchmark")]
    match _op.as_str() {
        "write" => {
            if args.len() != 4 {
                help();
                return;
            }
            let dbpath = &args[2];
            let wlpath = &args[3];
            benchmark_write(dbpath, wlpath).await;
        }
        "generate" => {
            if args.len() != 8 {
                help();
                return;
            }
            let wlpath = &args[2];
            let n_batches = args[3].parse::<usize>().unwrap();
            let batch_size = args[4].parse::<usize>().unwrap();
            let n_keys = args[5].parse::<usize>().unwrap();
            let val_size = args[6].parse::<usize>().unwrap();
            let alpha = args[7].parse::<f64>().unwrap();
            generate_zipfian_workload(wlpath, n_batches, batch_size, n_keys, val_size, alpha);
        }
        _ => {
            help();
        }
    }
}

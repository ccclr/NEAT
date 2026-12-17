use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use lyquor_api::call::{CallParams, SeqCall};
use lyquor_primitives::{Address, ChainPos, encode_by_fields};
use lyquor_vm::scheduler::RunOptions;

mod support;

fn counter_32_add_params() -> CallParams {
    CallParams::builder()
        .caller(Address::ZERO)
        .method("counter_32_add".into())
        .input(encode_by_fields!(delta: u32 = 1).into())
        .build()
}

fn counter_32_get_params() -> CallParams {
    CallParams::builder()
        .caller(Address::ZERO)
        .method("counter_32_get".into())
        .input(encode_by_fields!().into())
        .build()
}

fn counter_32_loop_add_call() -> SeqCall {
    SeqCall::new(
        CallParams::builder()
            .caller(Address::ZERO)
            .method("counter_32_loop_add".into())
            .input(encode_by_fields!(delta: u32 = 1, n: u32 = 128).into())
            .build(),
    )
}

fn bench_vm_micro(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("create VM benchmark Tokio runtime");
    let image = lyquid_fixtures::benchmark().into_wasm();
    let engine = support::new_wasm_engine();

    let mut group = c.benchmark_group("vm_micro");

    group.bench_function("instance_call_hot", |b| {
        let state = runtime.block_on(support::build_loaded_instance(engine.clone(), image.clone()));
        let params = counter_32_add_params();

        b.iter_custom(|iters| {
            runtime.block_on(async {
                let start = Instant::now();
                for _ in 0..iters {
                    let call = state
                        .instance
                        .call_instance_func_decoded::<u32>(state.version, params.clone(), RunOptions::default())
                        .await;
                    let _ = call.await.expect("run hot VM instance call");
                }
                start.elapsed()
            })
        });
    });

    group.bench_function("sequenced_call_commit", |b| {
        let state = runtime.block_on(support::build_loaded_instance(engine.clone(), image.clone()));
        let call = counter_32_loop_add_call();

        b.iter_custom(|iters| {
            runtime.block_on(async {
                let start = Instant::now();
                for _ in 0..iters {
                    state
                        .instance
                        .new_sequenced_batch()
                        .await
                        .expect("start VM sequenced benchmark batch");
                    let _ = state
                        .instance
                        .sequence_call(call.clone(), ChainPos::ZERO)
                        .await
                        .expect("run VM sequenced benchmark call");
                    let _ = state
                        .instance
                        .commit_sequenced_batch()
                        .await
                        .expect("commit VM sequenced benchmark batch");
                }
                start.elapsed()
            })
        });
    });

    group.bench_function("cold_image_load_first_call", |b| {
        let params = counter_32_get_params();

        b.iter_custom(|iters| {
            runtime.block_on(async {
                let start = Instant::now();
                for _ in 0..iters {
                    let engine = support::new_wasm_engine();
                    let state = support::build_loaded_instance(engine, image.clone()).await;
                    let call = state
                        .instance
                        .call_instance_func_decoded::<u32>(state.version, params.clone(), RunOptions::default())
                        .await;
                    let _ = call.await.expect("run cold VM first call");
                }
                start.elapsed()
            })
        });
    });

    group.finish();
}

criterion_group! {
    name = vm_micro;
    config = Criterion::default().configure_from_args();
    targets = bench_vm_micro
}
criterion_main!(vm_micro);

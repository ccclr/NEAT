use std::sync::Arc;

use lyquor_api::call::CallParams;
use lyquor_primitives::{B256, Bytes, ConsoleSink, LyquidID, NodeID};
use lyquor_vm::{
    InstanceStores, LyquidNumber, RuntimeEnv, VmEngine,
    instance::{ImageSource, Instance, with_default_host_api_mocks},
};
use sha2::{Digest, Sha256};

#[derive(Clone, Default)]
pub struct DummyEnv;

impl RuntimeEnv for DummyEnv {
    fn get_lyquid_id(&self) -> LyquidID {
        LyquidID::from(0)
    }

    fn get_node_id(&self) -> NodeID {
        NodeID::from(0)
    }
}

pub struct LoadedInstance {
    pub instance: Instance<DummyEnv>,
    pub version: LyquidNumber,
}

pub async fn build_loaded_instance(engine: wasmtime::Engine, image: Bytes) -> LoadedInstance {
    let id = LyquidID::from(0x42);

    let builder = with_default_host_api_mocks(
        Instance::builder(
            InstanceStores::kv(Arc::new(lyquor_db::MemDB::new()))
                .await
                .expect("build VM benchmark stores"),
            engine,
            tokio::runtime::Handle::current(),
            DummyEnv,
            id,
        )
        .await
        .expect("build VM benchmark instance")
        .host_api(
            "console_output",
            lyquor_vm::host_api!((host: Host<DummyEnv>; _output: ConsoleSink, _s: String) {
                Ok(())
            }),
        )
        .host_api(
            "submit_call",
            lyquor_vm::host_api!((host: Host<DummyEnv>; _call: CallParams, _signed: bool) -> Vec<u8> {
                Ok(Vec::<u8>::new())
            }),
        ),
    );
    let instance = builder.build().await.expect("initialize VM benchmark instance");
    let digest = B256::from_slice(&Sha256::digest(image.as_ref()));

    instance
        .new_image_batch(
            ImageSource { wasm: image, digest },
            vec![],
            lyquor_primitives::ChainPos::ZERO,
        )
        .await
        .expect("start VM benchmark image batch");
    let version = instance
        .commit_sequenced_batch()
        .await
        .expect("commit VM benchmark image batch")
        .number;

    LoadedInstance { instance, version }
}

pub fn new_wasm_engine() -> wasmtime::Engine {
    VmEngine::new_wasm_engine().expect("create VM benchmark Wasmtime engine")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=barstrainer/v1/barstrainer.proto");
    println!("cargo:rerun-if-changed=barstrainer");

    if std::env::var("PROTOC").is_err() &&
        let Ok(path) = protoc_bin_vendored::protoc_bin_path()
    {
        unsafe {
            std::env::set_var("PROTOC", path);
        }
    }

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["barstrainer/v1/barstrainer.proto"], &["."])?;

    Ok(())
}

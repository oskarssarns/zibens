fn main() -> Result<(), embed_resource::CompilationResult> {
    println!("cargo:rerun-if-changed=assets/icons/zibens.rc");
    println!("cargo:rerun-if-changed=assets/icons/zibens.ico");
    embed_resource::compile_for("assets/icons/zibens.rc", ["zibens"], embed_resource::NONE)
        .manifest_required()
}

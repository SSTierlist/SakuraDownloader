fn main() {
    println!("cargo:rerun-if-changed=assets/sstool.rc");
    println!("cargo:rerun-if-changed=assets/sstool.ico");
    println!("cargo:rerun-if-changed=assets/sstool.manifest");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("assets/sstool.rc", embed_resource::NONE);
        println!("cargo:warning=embedded sstool.rc (icon + requireAdministrator manifest)");
    }
}

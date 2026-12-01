use std::{env, fs, io::Write, path::PathBuf};

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let root = PathBuf::from("radio/mt76");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=radio");

    // Compile the two original firmware images into the executable as read-only data.
    let mut blobs = fs::File::create(out.join("firmware.inc")).unwrap();
    for name in ["mt7662", "mt7662_rom_patch"] {
        let bytes = fs::read(root.join(format!("firmware/{name}.bin"))).unwrap();
        writeln!(blobs, "static const unsigned char {name}_bytes[] = {{").unwrap();
        for row in bytes.chunks(24) {
            for b in row {
                write!(blobs, "0x{b:02x},").unwrap();
            }
            writeln!(blobs).unwrap();
        }
        writeln!(blobs, "}};\nstatic const struct firmware {name} = {{ .data = {name}_bytes, .size = sizeof({name}_bytes) }};").unwrap();
    }

    let mut c = cc::Build::new();
    c.std("gnu11").include(&out);
    for dir in [
        "compat",
        "third_party/mt76",
        "third_party/mt76/mt76x2",
        "daemon/hw",
        "daemon/usb",
    ] {
        c.include(root.join(dir));
    }
    for dir in ["third_party/mt76", "third_party/mt76/mt76x2"] {
        let mut files: Vec<_> = fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "c"))
            .collect();
        files.sort();
        c.files(files);
    }
    c.file(root.join("daemon/hw/mt_dev.c"))
        .file(root.join("daemon/hw/mt_bus.c"))
        .file("radio/survey.c")
        .warnings(false)
        .compile("mt76_survey");
    cc::Build::new()
        .file(root.join("daemon/usb/mt_usb.m"))
        .flag("-fobjc-arc")
        .flag("-Wno-incompatible-pointer-types")
        .compile("mt76_io");
    for framework in ["IOKit", "IOUSBHost", "Foundation"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}

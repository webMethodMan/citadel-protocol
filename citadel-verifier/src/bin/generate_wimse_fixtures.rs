use std::path::PathBuf;

use citadel_verifier::wimse::conformance::generate_all_fixtures;

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures_dir = manifest_dir
        .parent()
        .expect("workspace root")
        .join("conformance/wimse-delegation-interop-01/fixtures");

    match generate_all_fixtures(&fixtures_dir) {
        Ok(paths) => {
            println!(
                "Generated {} WIMSE conformance fixtures in {}",
                paths.len(),
                fixtures_dir.display()
            );
            for p in paths {
                println!("  - {}", p.display());
            }
        }
        Err(err) => {
            eprintln!("Failed to generate WIMSE conformance fixtures: {}", err);
            std::process::exit(1);
        }
    }
}

use sakshi_tdx::TdxProvider;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = TdxProvider;
    println!("🔍 Fetching real Intel TDX report...");
    let report = provider.get_raw_report([0u8; 32])?;
    let identity = provider.parse_report_identity(&report);

    let mrtd_hex = hex::encode(identity.mrtd);
    println!("\n✅ REAL HARDWARE MRTD IDENTIFIED:");
    println!("{}", mrtd_hex);
    println!("\nUse this value for your Sovereign Anchor.");

    Ok(())
}

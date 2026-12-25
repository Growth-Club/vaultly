//! The simulated provider as a program, for `scripts/isolation-check.sh`.
//!
//! It holds the Pages project `site`. The first line it prints is its address;
//! then one line for each request, and one for the contents of each file it is
//! sent.

use base64::Engine as _;
use vaultly_core::sandbox::FakeCloud;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cloud = FakeCloud::start().await?;
    cloud.account().add_project("site");
    println!("{}", cloud.base_url());
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let requests = std::mem::take(&mut cloud.account().requests);
        for request in requests {
            println!("{} {}", request.method, request.path);
            let files = serde_json::from_str::<serde_json::Value>(&request.body);
            for file in files.iter().flat_map(|files| files.as_array()).flatten() {
                let contents = file["value"].as_str().unwrap_or_default();
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(contents) {
                    println!("received: {}", String::from_utf8_lossy(&bytes).trim());
                }
            }
        }
    }
}

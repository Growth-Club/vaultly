use vaultly_mcp::{parse_server_args, start_mcp_server_as};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let agent = match parse_server_args(&args) {
        Ok(agent) => agent,
        Err(e) => {
            eprintln!("✗ {e}");
            std::process::exit(2);
        }
    };
    start_mcp_server_as(agent.as_deref()).await;
}

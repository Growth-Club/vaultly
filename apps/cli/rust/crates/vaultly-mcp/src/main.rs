use vaultly_core::platform::run_main;
use vaultly_mcp::{parse_server_args, start_mcp_server_as};

fn main() {
    run_main(serve);
}

#[tokio::main]
async fn serve() {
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

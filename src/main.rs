//! `relay-node-rs node | profiles`.

use relay_node_rs::minecraft::versions;
use relay_node_rs::node;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const USAGE: &str = "Usage: relay-node-rs <node|profiles>";

fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next();
    if args.next().is_some() {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    match command.as_deref() {
        Some("profiles") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&versions::ALL).expect("profiles serialize")
            );
        }
        Some("node") => {
            let config = match node::config::load_from_process() {
                Ok(config) => config,
                Err(message) => {
                    eprintln!("Error: {message}");
                    std::process::exit(1);
                }
            };
            let runtime = tokio::runtime::Builder::new_multi_thread()
                // getaddrinfo and file I/O run on blocking threads.
                .max_blocking_threads(16)
                .enable_all()
                .build()
                .expect("tokio runtime");
            runtime.block_on(node::run(config));
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

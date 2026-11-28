use localdns::{panel, server, Config, Server};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut config_path = "config.json".to_string();
    let mut i = 1;
    while i < args.len() {
        if (args[i] == "-c" || args[i] == "--config") && i + 1 < args.len() {
            config_path = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let cfg = Config::load(&config_path).unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(1);
    });
    let srv: Arc<Server> = Server::new(cfg);
    {
        let srv = srv.clone();
        std::thread::spawn(move || srv.serve_tcp());
    }
    {
        let srv = srv.clone();
        std::thread::spawn(move || panel::serve_panel(srv));
    }
    {
        let srv = srv.clone();
        std::thread::spawn(move || server::auto_update_loop(srv));
    }
    {
        let srv = srv.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            srv.save_cache();
        });
    }
    srv.serve_udp();
}

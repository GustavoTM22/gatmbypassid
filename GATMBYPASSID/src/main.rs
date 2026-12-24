// MinGW 16.2 links a default manifest object in addition to app.manifest; ld emits
// a harmless ".rsrc merge failure: multiple non-default manifests" warning while
// keeping our embedded manifest. Suppress the cosmetic build warning.
#![allow(linker_messages)]

use clap::{Parser, Subcommand};

mod core;
mod layers;
mod tray;
mod vault;

#[path = "selftest.rs"]
mod selftest;

use core::engine::Engine;

#[derive(Parser, Debug)]
#[command(name = "GATMBYPASSID", version, about = "GBI-Engine: device identity rotation engine (Windows 11 x64)")]
struct Cli {
    #[arg(long, global = true)]
    dry_run: bool,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(name = "Apply", visible_alias = "apply")]
    Apply {
        #[arg(long)]
        seed: Option<String>,
        #[arg(long, value_delimiter = ',')]
        layers: Vec<String>,
    },
    #[command(name = "Rollback", visible_alias = "rollback")]
    Rollback {
        #[arg(long)]
        snapshot: Option<String>,
    },
    #[command(name = "Status", visible_alias = "status")]
    Status,
    #[command(name = "Snapshots", visible_alias = "snapshots")]
    Snapshots,
    #[command(name = "Harness", visible_alias = "harness")]
    Harness {
        #[arg(long)]
        out: Option<String>,
    },
}

/// Hides the console only when this process owns a freshly created console
/// (double-click / elevated relaunch). A console shared with the user's
/// terminal has more than one attached process and is left untouched.
#[cfg(windows)]
fn hide_own_console() {
    use windows::Win32::System::Console::{GetConsoleProcessList, GetConsoleWindow};
    use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    let mut pids = [0u32; 2];
    let count = unsafe { GetConsoleProcessList(&mut pids) };
    if count == 1 {
        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--selftest") {
        let ok = selftest::run();
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Tray mode (double-click on the exe, no arguments).
    if args.len() == 1 {
        #[cfg(windows)]
        {
            hide_own_console();
            // A second launch while the tray is running just asks the existing
            // elevated instance to rotate identity (no extra UAC prompt).
            if core::util::signal_existing_tray() {
                std::process::exit(0);
            }
            if !core::util::is_elevated() {
                match core::util::relaunch_elevated("--elevated") {
                    Ok(()) => std::process::exit(0),
                    Err(e) => {
                        if !e.to_string().contains("cancelled") {
                            core::util::show_error(
                                "GBI-Engine",
                                &format!("No se pudieron obtener permisos de administrador:\n{e}"),
                            );
                        }
                        std::process::exit(1);
                    }
                }
            }
        }
        tray::run(true);
        return;
    }

    // Internal tray switches:
    //   --elevated : real background launch (auto-rotates on start / on second launch)
    //   --tray     : diagnostic tray only, does not modify anything and does not self-elevate
    if args.len() == 2 && (args[1] == "--elevated" || args[1] == "--tray") {
        #[cfg(windows)]
        hide_own_console();
        tray::run(args[1] == "--elevated");
        return;
    }

    let cli = Cli::parse();
    let mut engine = match Engine::new(cli.dry_run, cli.json) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            std::process::exit(1);
        }
    };
    match cli.command {
        Commands::Apply { seed, layers } => {
            let _ = engine.apply(seed.as_deref(), &layers);
        }
        Commands::Rollback { snapshot } => {
            let _ = engine.rollback(snapshot.as_deref());
        }
        Commands::Status => {
            let _ = engine.status();
        }
        Commands::Snapshots => {
            let _ = engine.list_snapshots();
        }
        Commands::Harness { out } => {
            let _ = engine.harness(out.as_deref());
        }
    }
}

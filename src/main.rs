use clipguard::{
    find_sensitive_spans, mask_text, safe_preview, unmask_text, MaskOptions, Vault, VERSION,
};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

fn print_help() {
    eprintln!(
        "\
clipguard {VERSION} — Zero-dependency local reversible privacy redaction CLI

USAGE:
  clipguard mask   [--clip] [--file PATH] [--out PATH] [--env] [--extra TERM]... [--include-loopback] [--vault PATH] [--quiet]
  clipguard unmask [--clip] [--file PATH] [--out PATH] [--vault PATH] [--quiet]
  clipguard scan   [--clip] [--file PATH] [--env] [--extra TERM]... [--include-loopback]
  clipguard status [--vault PATH]
  clipguard clear  [--vault PATH]
  clipguard --version | --help

WORKFLOW (macOS clipboard):
  1. Copy error log or config to clipboard
  2. clipguard mask --clip      # Masks IPs, API keys, emails, phones, home paths in-place
  3. Paste safely into ChatGPT / Gemini / Claude
  4. Copy AI reply, then run:
     clipguard unmask --clip    # Restores exact original values locally

PIPE MODE:
  cat app.log | clipguard mask > safe.log
  cat ai_reply.txt | clipguard unmask
"
    );
}

fn read_clipboard() -> io::Result<String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("pbpaste").output()?;
        if !out.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "pbpaste failed to read clipboard",
            ));
        }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "--clip is currently supported natively on macOS (use stdin/stdout pipes on this OS)",
        ))
    }
}

fn write_clipboard(text: &str) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes())?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "pbcopy failed to write clipboard",
            ));
        }
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = text;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "--clip is currently supported natively on macOS",
        ))
    }
}

struct CliArgs {
    cmd: String,
    clip: bool,
    file: Option<PathBuf>,
    out_file: Option<PathBuf>,
    vault: PathBuf,
    extra: Vec<String>,
    include_loopback: bool,
    env_file: bool,
    quiet: bool,
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print_help();
        return Ok(None);
    }
    if args[0] == "-V" || args[0] == "--version" || args[0] == "version" {
        println!("clipguard {VERSION}");
        return Ok(None);
    }

    let cmd = args[0].clone();
    let mut clip = false;
    let mut file: Option<PathBuf> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut vault = Vault::default_path();
    let mut extra: Vec<String> = Vec::new();
    let mut include_loopback = false;
    let mut env_file = false;
    let mut quiet = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--clip" => clip = true,
            "-q" | "--quiet" => quiet = true,
            "--include-loopback" => include_loopback = true,
            "--env" => env_file = true,
            "-f" | "--file" => {
                i += 1;
                let val = args.get(i).ok_or("--file requires a path")?;
                file = Some(PathBuf::from(val));
            }
            "-o" | "--out" => {
                i += 1;
                let val = args.get(i).ok_or("--out requires a path")?;
                out_file = Some(PathBuf::from(val));
            }
            "--vault" => {
                i += 1;
                let val = args.get(i).ok_or("--vault requires a path")?;
                vault = PathBuf::from(val);
            }
            "-e" | "--extra" => {
                i += 1;
                let val = args.get(i).ok_or("--extra requires a term")?;
                extra.push(val.clone());
            }
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if !env_file {
        if let Some(ref f) = file {
            if let Some(fname) = f.file_name().and_then(|s| s.to_str()) {
                if fname == ".env" || fname.starts_with(".env.") || fname.ends_with(".env") {
                    env_file = true;
                }
            }
        }
    }

    Ok(Some(CliArgs {
        cmd,
        clip,
        file,
        out_file,
        vault,
        extra,
        include_loopback,
        env_file,
        quiet,
    }))
}

fn load_input(args: &CliArgs) -> io::Result<String> {
    if let Some(ref path) = args.file {
        return fs::read_to_string(path);
    }
    if args.clip {
        return read_clipboard();
    }
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

fn emit_output(args: &CliArgs, text: &str) -> io::Result<()> {
    if let Some(ref path) = args.out_file {
        return fs::write(path, text.as_bytes());
    }
    if args.clip {
        write_clipboard(text)?;
    } else {
        io::stdout().write_all(text.as_bytes())?;
        io::stdout().flush()?;
    }
    Ok(())
}

fn run() -> Result<ExitCode, String> {
    let Some(args) = parse_args()? else {
        return Ok(ExitCode::SUCCESS);
    };

    match args.cmd.as_str() {
        "mask" => {
            let input = load_input(&args).map_err(|e| format!("failed to read input: {e}"))?;
            let mut vault = Vault::load(&args.vault).map_err(|e| format!("failed to load vault: {e}"))?;
            let opts = MaskOptions {
                include_loopback: args.include_loopback,
                extra_terms: args.extra.clone(),
                env_file: args.env_file,
            };
            let (masked, stats) = mask_text(&input, &mut vault, &opts);
            if stats.total_replacements > 0 {
                vault.save(&args.vault).map_err(|e| format!("failed to save vault: {e}"))?;
            }
            emit_output(&args, &masked).map_err(|e| format!("failed to write output: {e}"))?;
            if !args.quiet {
                let mut parts: Vec<String> = stats
                    .by_category
                    .iter()
                    .map(|(cat, cnt)| format!("{}={cnt}", cat.tag()))
                    .collect();
                if parts.is_empty() {
                    parts.push("none".to_string());
                }
                let target = if let Some(ref out_p) = args.out_file {
                    format!("written to {}", out_p.display())
                } else if args.clip {
                    "clipboard updated".to_string()
                } else {
                    "written to stdout".to_string()
                };
                eprintln!(
                    "[clipguard] masked {} occurrence(s) ({} unique: {}) — {target}",
                    stats.total_replacements,
                    stats.unique_items,
                    parts.join(", ")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        "unmask" => {
            let input = load_input(&args).map_err(|e| format!("failed to read input: {e}"))?;
            let vault = Vault::load(&args.vault).map_err(|e| format!("failed to load vault: {e}"))?;
            let (restored, count) = unmask_text(&input, &vault);
            emit_output(&args, &restored).map_err(|e| format!("failed to write output: {e}"))?;
            if !args.quiet {
                let target = if let Some(ref out_p) = args.out_file {
                    format!("written to {}", out_p.display())
                } else if args.clip {
                    "clipboard updated".to_string()
                } else {
                    "written to stdout".to_string()
                };
                eprintln!("[clipguard] restored {count} placeholder(s) — {target}");
            }
            Ok(ExitCode::SUCCESS)
        }
        "scan" => {
            let input = load_input(&args).map_err(|e| format!("failed to read input: {e}"))?;
            let opts = MaskOptions {
                include_loopback: args.include_loopback,
                extra_terms: args.extra.clone(),
                env_file: args.env_file,
            };
            let spans = find_sensitive_spans(&input, &opts);
            if spans.is_empty() {
                println!("[clipguard] CLEAN: 0 sensitive items detected.");
                return Ok(ExitCode::SUCCESS);
            }
            println!("[clipguard] FOUND {} sensitive item(s):", spans.len());
            for (idx, sp) in spans.iter().enumerate() {
                println!(
                    "  {}. [{}] preview={} (bytes {}..{})",
                    idx + 1,
                    sp.category.tag(),
                    safe_preview(&sp.raw),
                    sp.start,
                    sp.end
                );
            }
            Ok(ExitCode::from(1))
        }
        "status" => {
            let vault = Vault::load(&args.vault).map_err(|e| format!("failed to load vault: {e}"))?;
            let counts = vault.counts_by_category();
            if counts.is_empty() {
                println!("[clipguard] vault is empty ({})", args.vault.display());
            } else {
                let summary: Vec<String> = counts
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                println!(
                    "[clipguard] vault has {} mapping(s) ({}) at {}",
                    vault.to_original.len(),
                    summary.join(", "),
                    args.vault.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        "clear" => {
            let removed = Vault::clear_file(&args.vault)
                .map_err(|e| format!("failed to clear vault: {e}"))?;
            if removed {
                println!("[clipguard] vault securely wiped and removed.");
            } else {
                println!("[clipguard] vault already empty.");
            }
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown subcommand '{other}'. Run `clipguard --help`.")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("[clipguard] error: {msg}");
            ExitCode::from(2)
        }
    }
}

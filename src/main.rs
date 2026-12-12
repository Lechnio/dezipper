// Author: Lechnio (https://github.com/Lechnio)
//! archpass: analyzing and recovering passwords of RAR/ZIP archives.
//! A single executable with no external runtime dependencies.

mod archive;
#[cfg(test)]
mod bench;
mod candidates;
mod check;
mod cpu;
mod gpu;
mod kdf;
mod log;
mod state;

use archive::{Kind, Target, hex};
use candidates::{Dict, Mask, default_rules};
use clap::Parser;
use state::{Outcome, Resume, State};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const SYMBOLS: &str = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

const EXIT_FOUND: i32 = 0;
const EXIT_NOT_FOUND: i32 = 1;
const EXIT_ERROR: i32 = 2;
const EXIT_INTERRUPTED: i32 = 130;

/// Analyze and brute-force the password of RAR or ZIP archive.
#[derive(Parser)]
#[command(name = "archpass", version, about, long_about = None)]
struct Cli {
    /// Path to the .rar / .zip archive
    archive: PathBuf,

    /// Digits 0-9
    #[arg(short = 'n', long)]
    numbers: bool,
    /// Lowercase letters a-z
    #[arg(short = 'l', long, visible_alias = "small")]
    lower: bool,
    /// Uppercase letters A-Z
    #[arg(short = 'u', long, visible_alias = "big")]
    upper: bool,
    /// The remaining printable ASCII characters (space and symbols)
    #[arg(short = 's', long, visible_alias = "other")]
    symbols: bool,
    /// Shorthand for -n -l -u -s (all ASCII characters)
    #[arg(short = 'a', long)]
    all: bool,
    /// Custom character set (instead of the flags above)
    #[arg(short = 'c', long, value_name = "CHARS")]
    charset: Option<String>,

    /// Minimum password length
    #[arg(long, default_value_t = 1)]
    min: usize,
    /// Maximum password length
    #[arg(long, visible_alias = "size", default_value_t = 8)]
    max: usize,

    /// Dictionary attack with rules (file: one word per line) instead of a mask
    #[arg(short = 'w', long, value_name = "FILE")]
    wordlist: Option<PathBuf>,

    /// Compute on the CPU, all threads (default)
    #[arg(long, conflicts_with = "gpu")]
    cpu: bool,
    /// Compute on the GPU via OpenCL
    #[arg(long)]
    gpu: bool,
    /// Number of CPU threads (default: all)
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Resume an interrupted run for this archive (flags loaded from the cache)
    #[arg(long)]
    resume: bool,
    /// Ignore the saved state and start over
    #[arg(long, conflicts_with = "resume")]
    restart: bool,

    /// Only detect the encryption and show the hash, do not crack
    #[arg(long)]
    hash: bool,
}

impl Cli {
    fn charset(&self) -> Option<Vec<u8>> {
        if let Some(cs) = &self.charset {
            let mut v: Vec<u8> = cs.bytes().collect();
            v.sort_unstable();
            v.dedup();
            return Some(v);
        }
        let mut v = vec![];
        if self.all || self.numbers {
            v.extend(b'0'..=b'9');
        }
        if self.all || self.lower {
            v.extend(b'a'..=b'z');
        }
        if self.all || self.upper {
            v.extend(b'A'..=b'Z');
        }
        if self.all || self.symbols {
            v.extend(SYMBOLS.bytes());
        }
        (!v.is_empty()).then_some(v)
    }
}

enum Attack {
    Mask(Mask),
    Dictionary(PathBuf),
}

impl Attack {
    /// Identifies the keyspace, so a saved position is reused only for the same one.
    fn signature(&self) -> String {
        match self {
            Attack::Dictionary(w) => format!("dict|{}", w.display()),
            Attack::Mask(m) => format!("mask|{}|{}|{}", hex(&m.charset), m.min, m.max),
        }
    }
}

struct Plan {
    attack: Attack,
    gpu: bool,
    threads: usize,
}

impl Plan {
    /// From the command line, or from the saved state with `--resume`.
    /// `Ok(None)` = no character set and no dictionary given.
    fn resolve(cli: &Cli, cached: Option<&State>) -> Result<Option<Plan>, String> {
        let all_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        let (charset, min, max, wordlist, saved_gpu, threads) = if cli.resume {
            let st = cached.ok_or("No saved state for this archive (or the file has changed). Run with attack flags.")?;
            let saved_threads = if st.threads > 0 { st.threads } else { all_threads };
            (st.charset.clone(), st.min, st.max, st.wordlist.as_ref().map(PathBuf::from), st.gpu, saved_threads)
        } else {
            (cli.charset(), cli.min, cli.max, cli.wordlist.clone(), false, all_threads)
        };
        let gpu = if cli.gpu || cli.cpu { cli.gpu } else { saved_gpu };
        let threads = cli.threads.unwrap_or(threads).max(1);

        let attack = match (wordlist, charset) {
            (Some(w), _) => Attack::Dictionary(w),
            (None, Some(charset)) => {
                if min < 1 || min > max {
                    return Err("Required: 1 <= --min <= --max".into());
                }
                if max > Mask::MAX_LEN {
                    return Err(format!("--max can be at most {}", Mask::MAX_LEN));
                }
                Attack::Mask(Mask { charset, min, max })
            }
            (None, None) => return Ok(None),
        };
        Ok(Some(Plan { attack, gpu, threads }))
    }
}

fn main() {
    std::process::exit(run(&Cli::parse()));
}

fn run(cli: &Cli) -> i32 {
    let stop = stop_on_ctrl_c();

    if !cli.archive.is_file() {
        error!("File does not exist: {}", cli.archive.display());
        return EXIT_ERROR;
    }
    let size = fs::metadata(&cli.archive).map(|m| m.len()).unwrap_or(0);
    info!("Archive     : {} ({} B)", cli.archive.display(), log::num(size as u128));

    let target = match archive::analyze(&cli.archive) {
        Ok(t) => t,
        Err(e) => {
            error!("{e}");
            return EXIT_ERROR;
        }
    };
    print_target(&target);
    save_hash(&cli.archive, &target);
    if let Some(n) = &target.note {
        warn!("{n}");
    }
    if cli.hash {
        return if target.hash.is_some() { EXIT_FOUND } else { EXIT_NOT_FOUND };
    }
    let Some(kind) = &target.kind else {
        error!("This archive cannot be cracked by this program (see the note above).");
        return EXIT_ERROR;
    };

    let state_path = state::path_for(&cli.archive);
    let head = state::head_of(&cli.archive);
    let cached = State::load(&state_path).filter(|st| st.size == size && st.head == head);

    let plan = match Plan::resolve(cli, cached.as_ref()) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            warn!("No character set or dictionary given - only the analysis was shown.");
            info!("To crack, add e.g.: -l -n --max 6   (lowercase letters + digits, up to 6 characters)");
            info!("or a dictionary:     -w list.txt");
            info!("or everything:       -a --max 8");
            return EXIT_FOUND;
        }
        Err(e) => {
            error!("{e}");
            return EXIT_ERROR;
        }
    };

    let resume = resume_point(cli, cached.as_ref(), &plan.attack.signature());
    let (outcome, total) = match launch(kind, &plan, stop, resume) {
        Ok(r) => r,
        Err(e) => {
            error!("{e}");
            return EXIT_ERROR;
        }
    };

    let possible = check::take_possible();
    if !possible.is_empty() && matches!(outcome, Outcome::Stopped(_)) {
        info!("Possible passwords so far (only the CRC matched): {possible:?}");
    }
    match outcome {
        Outcome::Found(pw) => {
            let _ = fs::remove_file(&state_path);
            info!("========================================");
            info!("PASSWORD FOUND: {pw:?}");
            info!("========================================");
            EXIT_FOUND
        }
        Outcome::Exhausted if !possible.is_empty() => {
            let _ = fs::remove_file(&state_path);
            info!("Range exhausted. Possible passwords (only the CRC matched - try them on the archive):");
            for pw in &possible {
                info!("  {pw:?}");
            }
            EXIT_FOUND
        }
        Outcome::Exhausted => {
            let _ = fs::remove_file(&state_path);
            info!("Password not found within the given range.");
            EXIT_NOT_FOUND
        }
        Outcome::Stopped(position) => {
            let (charset, min, max, wordlist) = match &plan.attack {
                Attack::Mask(m) => (Some(m.charset.clone()), m.min, m.max, None),
                Attack::Dictionary(w) => (None, cli.min, cli.max, Some(w.display().to_string())),
            };
            let state = State {
                archive: cli.archive.display().to_string(),
                size,
                head,
                attack_signature: plan.attack.signature(),
                charset,
                min,
                max,
                wordlist,
                gpu: plan.gpu,
                threads: plan.threads,
                position,
                total,
            };
            match state.save(&state_path) {
                Ok(()) => {
                    info!("State saved: {}", state_path.display());
                    info!("Resume with:  archpass \"{}\" --resume", cli.archive.display());
                }
                Err(e) => error!("Failed to save state: {e}"),
            }
            EXIT_INTERRUPTED
        }
    }
}

/// The first Ctrl+C prints a message and asks the workers to stop; the
/// process then exits by itself after saving the state.
fn stop_on_ctrl_c() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let _ = ctrlc::set_handler(move || {
        if !flag.swap(true, Ordering::SeqCst) {
            warn!("Interrupted (Ctrl+C) - finishing the current batch and saving state for resume...");
        }
    });
    stop
}

fn save_hash(archive: &Path, target: &Target) {
    let Some(hash) = &target.hash else { return };
    let ext = archive.extension().and_then(|e| e.to_str()).unwrap_or("");
    let path = archive.with_extension(format!("{ext}.hash"));
    if fs::write(&path, format!("{hash}\n")).is_ok() {
        info!("Hash saved to: {}", path.display());
    }
}

fn resume_point(cli: &Cli, cached: Option<&State>, signature: &str) -> Option<Resume> {
    let st = cached.filter(|_| !cli.restart)?;
    if !cli.resume {
        if st.attack_signature != signature {
            info!("The saved state is for different settings - starting over.");
            return None;
        }
        info!("Found a saved state for these settings - resuming (--restart = start over).");
    }
    info!("Resuming from: length {}, position {}", st.position.len, log::num(st.position.idx));
    Some(st.position)
}

/// Runs the attack; returns the outcome and the size of the keyspace.
fn launch(kind: &Kind, plan: &Plan, stop: Arc<AtomicBool>, resume: Option<Resume>) -> Result<(Outcome, u128), String> {
    match &plan.attack {
        Attack::Dictionary(path) => {
            if plan.gpu {
                warn!("GPU mode does not support the dictionary attack - using the CPU");
            }
            let dict = Dict { words: candidates::load_words(path)?, rules: default_rules() };
            info!(
                "Attack      : dictionary {} ({} words x {} rules = {} attempts)",
                path.display(),
                log::num(dict.words.len() as u128),
                dict.rules.len(),
                log::num(dict.total())
            );
            info!("CPU mode    : {} threads", plan.threads);
            Ok((cpu::run_dict(kind, &dict, plan.threads, stop, resume), dict.total()))
        }
        Attack::Mask(mask) => {
            info!(
                "Attack      : mask, set of {} characters, length {}-{}, {} combinations",
                mask.charset.len(),
                mask.min,
                mask.max,
                log::num(mask.total())
            );
            let gpu_reason = gpu::unsupported_reason(kind, mask);
            if let (true, Some(reason)) = (plan.gpu, gpu_reason) {
                warn!("GPU mode does not support this archive ({reason}) - using the CPU");
            }
            let outcome = if plan.gpu && gpu_reason.is_none() {
                gpu::run_mask(kind, mask, stop, resume).map_err(|e| format!("GPU: {e}\nTry --cpu (works without an OpenCL driver)."))?
            } else {
                info!("CPU mode    : {} threads", plan.threads);
                if matches!(kind, Kind::Rar3Hp { .. } | Kind::Rar3File { .. }) {
                    info!("Note: RAR 3.x/4.x has a slow KDF (SHA-1 x 262 144). With longer passwords this will take a while.");
                }
                cpu::run_mask(kind, mask, plan.threads, stop, resume)
            };
            Ok((outcome, mask.total()))
        }
    }
}

fn print_target(t: &Target) {
    info!("Format      : {}", t.format);
    info!("Encryption  : {}", t.method);
    for d in &t.details {
        info!("  {d}");
    }
    if let Some(h) = &t.hash {
        let mode = t.hashcat_mode.map(|m| format!("hashcat -m {m}")).unwrap_or_else(|| "no hashcat mode".into());
        let shown = if h.len() <= 300 {
            h.clone()
        } else {
            format!("{}...{} ({} characters)", &h[..160], &h[h.len() - 40..], h.len())
        };
        info!("Hash ({mode}, John the Ripper):");
        info!("  {shown}");
    }
}

// Author: Lechnio (https://github.com/Lechnio)
//! dezipper: analyzing and recovering passwords of RAR/ZIP/7z archives.
//! A single executable with no external runtime dependencies.

mod archive;
#[cfg(test)]
mod bench;
mod candidates;
mod check;
mod cpu;
mod gpu;
mod kdf;
mod known_file;
mod log;
mod sevenzip;
#[cfg(test)]
mod signature_compile;
mod signatures;
mod state;
mod zipcrypto_attack;

use archive::{Kind, Target, hex};
use candidates::{Dict, Mask, default_rules};
use clap::Parser;
use state::{Control, Outcome, Resume, State};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

const SYMBOLS: &str = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

const EXIT_FOUND: i32 = 0;
const EXIT_NOT_FOUND: i32 = 1;
const EXIT_ERROR: i32 = 2;
const EXIT_INTERRUPTED: i32 = 130;

/// Analyze and brute-force the password of a RAR, ZIP or 7z archive.
#[derive(Parser)]
#[command(name = "dezipper", version, about, long_about = None)]
struct Cli {
    /// Path to the .rar / .zip / .7z archive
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
    /// Compute on the GPU (CUDA on NVIDIA, OpenCL on the others)
    #[arg(long)]
    gpu: bool,
    /// GPU API: auto = CUDA on NVIDIA when available, otherwise OpenCL
    #[arg(long, value_enum, value_name = "API", default_value = "auto")]
    gpu_api: gpu::Api,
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

    /// File extensions in the archive may not match the content. By default a
    /// file stored without compression is taken to start with its type's
    /// header (e.g. PNG), which rejects wrong passwords early; this turns that
    /// off (slower for large stored files)
    #[arg(long)]
    false_extensions: bool,

    /// ZipCrypto: the original of any file in the archive (matched by size and
    /// CRC). Decrypts the whole archive without the password, usually in seconds.
    #[arg(long, value_name = "FILE")]
    known_file: Option<PathBuf>,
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
                let mask = Mask { charset, min, max };
                if mask.checked_total().is_none() {
                    return Err("The mask has more than 2^128 (about 3.4 * 10^38) combinations, the most dezipper can number".into());
                }
                Attack::Mask(mask)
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
    let ctl = stop_on_ctrl_c();

    if !cli.archive.is_file() {
        error!("File does not exist: {}", cli.archive.display());
        return EXIT_ERROR;
    }
    let size = fs::metadata(&cli.archive).map(|m| m.len()).unwrap_or(0);
    info!("Archive     : {} ({} B)", cli.archive.display(), log::num(size as u128));

    let target = match archive::analyze(&cli.archive, archive::Options { trust_extensions: !cli.false_extensions }) {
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
    if let Some(original) = &cli.known_file {
        if !matches!(target.kind, Some(Kind::ZipCrypto { .. })) {
            error!("--known-file works for ZipCrypto archives only");
            return EXIT_ERROR;
        }
        return match known_file::recover_keys(&cli.archive, original) {
            Ok(keys) => write_decrypted(&cli.archive, keys),
            Err(e) => {
                error!("{e}");
                EXIT_ERROR
            }
        };
    }
    if let Some(plan) = &target.zipcrypto_attack
        && confirm_attack(plan)
        && let Some(code) = run_zipcrypto_attack(&cli.archive, plan)
    {
        return code;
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

    // a run that assumed a file's header covers its range only under that assumption
    let signature = match &target.known_assumption {
        Some(_) => format!("{}|known-header", plan.attack.signature()),
        None => plan.attack.signature(),
    };
    let resume = resume_point(cli, cached.as_ref(), &signature);
    let (outcome, total) = match launch(kind, &plan, cli.gpu_api, &ctl, resume) {
        Ok(r) => r,
        Err(e) => {
            error!("{e}");
            return EXIT_ERROR;
        }
    };

    let (possible, possible_count) = ctl.possible.take();
    if possible_count > 0 {
        report_possible(&cli.archive, &possible, possible_count);
    }
    match outcome {
        Outcome::Found(pw) => {
            let _ = fs::remove_file(&state_path);
            info!("========================================");
            info!("PASSWORD FOUND: {pw:?}");
            info!("========================================");
            EXIT_FOUND
        }
        Outcome::Exhausted if possible_count > 0 => {
            let _ = fs::remove_file(&state_path);
            info!("Range exhausted. The password is among the possible passwords - try them on the archive.");
            EXIT_FOUND
        }
        Outcome::Exhausted => {
            let _ = fs::remove_file(&state_path);
            info!("Password not found within the given range.");
            if let Some(assumption) = &target.known_assumption {
                warn!("This run assumed that {assumption}. If its extension may be wrong, the password");
                warn!("could have been missed: run again with --false-extensions to search without that assumption.");
            }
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
                attack_signature: signature,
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
                    info!("Resume with:  dezipper \"{}\" --resume", cli.archive.display());
                }
                Err(e) => error!("Failed to save state: {e}"),
            }
            EXIT_INTERRUPTED
        }
    }
}

/// The first Ctrl+C prints a message and asks the workers to stop; the
/// process then exits by itself after saving the state.
fn stop_on_ctrl_c() -> Control {
    let ctl = Control::default();
    let flag = ctl.stop.clone();
    let _ = ctrlc::set_handler(move || {
        if !flag.swap(true, Ordering::SeqCst) {
            warn!("Interrupted (Ctrl+C) - finishing the current batch and saving state for resume...");
        }
    });
    ctl
}

/// Lists the possible passwords (a few) or says where they are (many); they
/// are appended to `<archive>.possible.txt`, so resumed runs add to it.
fn report_possible(archive: &Path, possible: &[String], count: u64) {
    use std::io::Write;
    let mut name = archive.as_os_str().to_os_string();
    name.push(".possible.txt");
    let path = PathBuf::from(name);
    let written = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| possible.iter().try_for_each(|pw| writeln!(f, "{pw}")));
    if count <= 10 {
        info!("Possible passwords (not fully confirmable): {possible:?}");
    } else {
        info!("{} possible passwords (not fully confirmable) - the archive allows only a weak check", log::num(count as u128));
    }
    match written {
        Ok(()) if count as usize > possible.len() => info!("The first {} were written to {}", log::num(possible.len() as u128), path.display()),
        Ok(()) => info!("Written to {}", path.display()),
        Err(e) => error!("Failed to write {}: {e}", path.display()),
    }
}

/// Asks whether to run the ZipCrypto attack; Enter (or no console) means yes.
fn confirm_attack(plan: &archive::AttackPlan) -> bool {
    use std::io::Write;
    info!("ZipCrypto is broken: {} ({}) holds enough known bytes to decrypt", plan.file, plan.signature.name);
    info!("the whole archive WITHOUT the password (known-plaintext attack, usually a few minutes).");
    print!("Run the attack instead of guessing the password? [Y/n] ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    !matches!(answer.trim().to_ascii_lowercase().as_str(), "n" | "no")
}

/// Recovers the keys and writes a decrypted copy of the archive; `None` if the
/// attack found nothing and password cracking should go on.
fn run_zipcrypto_attack(archive: &Path, plan: &archive::AttackPlan) -> Option<i32> {
    info!("Known-plaintext attack on {} ...", plan.file);
    let started = std::time::Instant::now();
    let last = std::sync::Mutex::new(started);
    let progress = |done: usize, total: usize| {
        let mut last = last.lock().unwrap();
        if last.elapsed().as_secs() >= 5 && total > 0 {
            *last = std::time::Instant::now();
            info!("Attack: {:.1}% of {} candidates", 100.0 * done as f64 / total as f64, log::num(total as u128));
        }
    };
    let Some(keys) = zipcrypto_attack::attack(&plan.known(), &progress) else {
        warn!("The attack found no keys ({} may not be a real {}) - going on with password cracking", plan.file, plan.signature.name);
        return None;
    };
    info!("Keys found in {}", log::dur(started.elapsed().as_secs_f64()));
    Some(write_decrypted(archive, keys))
}

/// Writes `<archive>.decrypted.zip` with the keys the attack recovered.
fn write_decrypted(archive: &Path, keys: zipcrypto_attack::Keys) -> i32 {
    info!("Keys: {:08x} {:08x} {:08x}", keys.x, keys.y, keys.z);
    let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let out = archive.with_file_name(format!("{stem}.decrypted.zip"));
    match archive::write_decrypted_zip(archive, keys, &out) {
        Ok(n) => {
            info!("========================================");
            info!("ARCHIVE DECRYPTED: {n} files written to {}", out.display());
            info!("========================================");
            info!("The password itself stays unknown; the keys above open this archive (also with bkcrack -k).");
            EXIT_FOUND
        }
        Err(e) => {
            error!("{e}");
            EXIT_ERROR
        }
    }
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
    if st.attack_signature != signature {
        if cli.resume {
            // same keyspace from the state; only the file-header assumption (--false-extensions) differs
            warn!("The saved state was made with a different --false-extensions setting - starting over.");
        } else {
            info!("The saved state is for different settings - starting over.");
        }
        return None;
    }
    if !cli.resume {
        info!("Found a saved state for these settings - resuming (--restart = start over).");
    }
    info!("Resuming from: length {}, position {}", st.position.len, log::num(st.position.idx));
    Some(st.position)
}

/// Runs the attack; returns the outcome and the size of the keyspace.
fn launch(kind: &Kind, plan: &Plan, api: gpu::Api, ctl: &Control, resume: Option<Resume>) -> Result<(Outcome, u128), String> {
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
            Ok((cpu::run_dict(kind, &dict, plan.threads, ctl, resume), dict.total()))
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
                gpu::run_mask(kind, mask, api, ctl, resume).map_err(|e| format!("GPU: {e}\nTry --cpu (works without a GPU driver)."))?
            } else {
                info!("CPU mode    : {} threads", plan.threads);
                if matches!(kind, Kind::Rar3Hp { .. } | Kind::Rar3File { .. }) {
                    info!("Note: RAR 3.x/4.x has a slow KDF (SHA-1 x 262 144). With longer passwords this will take a while.");
                }
                cpu::run_mask(kind, mask, plan.threads, ctl, resume)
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

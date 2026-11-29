use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::Value;
use zeroize::Zeroizing;

use super::sessions::{SESSIONS_PATH, SessionKindArg};
use super::{
    Common, IdArgs, Outcome, Stop, emit, emit_err, emit_listing, emit_raw, explained, path_of,
};
use crate::admin::{AdminContext, signed_delivery};
use crate::admin_api::{Paging, get, list_kept, parse_json};
use crate::admin_input::{
    DEFAULT_LIST_LIMIT, Query, parse_id, parse_idle_limit, parse_limit, parse_session_filter,
    parse_speed,
};
use crate::admin_render::{incomplete_reason, render_manifest, render_recordings};
use crate::client::TOTAL_TIMEOUT;
use crate::display::printable;

mod cast;
mod fetch;
mod filter;
mod save;

use cast::{Pace, Played, play_through};
use fetch::{FetchError, Message, Watch};
use filter::TerminalFilter;
use save::{Replace, SaveError};

pub const MAX_RECORDING_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const RECORDING_PAGE_MAX: usize = 200;
const RECORDING_DEADLINE: Duration = Duration::from_secs(30 * 60);
const CAST_ACCEPT: &str = "application/x-asciicast, application/json";
const DOWNLOAD_TO_TERMINAL: &str = "standard output is a terminal and a recording is never written to it: give --output FILE or redirect standard output";
const PLAY_NEEDS_TERMINAL: &str =
    "play needs a terminal on standard output; save the recording with `download` instead";
const NO_CAST: &str =
    "this session has no terminal recording, only its metadata: see `jaunt admin recordings show`";
const RECORDING_MEANINGS: &[(u16, &str, &str)] = &[
    (404, "not_found", "no recording is stored for this session"),
    (
        409,
        "recording_not_ready",
        "the recording is still being received; try again after the session has ended",
    ),
    (
        413,
        "recording_too_large",
        "the recording is larger than the playback limit of the server",
    ),
    (
        503,
        "storage_unavailable",
        "the recording storage of the server cannot be reached",
    ),
];

#[derive(Debug, Args)]
pub struct RecordingsLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub kind: Option<SessionKindArg>,
    #[arg(long, value_name = "EMAIL_OR_ID", value_parser = parse_session_filter, help = "Keep the sessions of this user, by e-mail address or user id")]
    pub user: Option<String>,
    #[arg(long, value_name = "NAME_OR_ID", value_parser = parse_session_filter, help = "Keep the sessions on this node, by name or id")]
    pub node: Option<String>,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many recorded sessions, following the server's pages")]
    pub limit: usize,
    #[arg(
        long,
        help = "Print the sessions as JSON: the answer of the server unchanged when it needed no filtering"
    )]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecordingDownloadArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "SESSION", value_parser = parse_id, allow_hyphen_values = true)]
    pub session: String,
    #[arg(
        short = 'o',
        long = "output",
        value_name = "FILE",
        help = "Save to FILE (mode 0600) instead of standard output"
    )]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        requires = "output",
        help = "Replace FILE when it exists and is a regular file"
    )]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct RecordingPlayArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "SESSION", value_parser = parse_id, allow_hyphen_values = true)]
    pub session: String,
    #[arg(long, value_name = "N", default_value = "1", value_parser = parse_speed, help = "Play faster or slower, 0.1 to 20")]
    pub speed: f64,
    #[arg(long = "idle-limit", value_name = "SECS", default_value = "2", value_parser = parse_idle_limit, help = "Wait at most this long between two pieces of output, 0 to 3600 seconds")]
    pub idle_limit: Duration,
}

#[derive(Debug, Subcommand)]
pub enum RecordingsCommand {
    #[command(
        about = "List the sessions that have a recording, newest first",
        long_about = "List the sessions that have a recording (receiving, complete or incomplete), newest first. The command reads the session list of the server, which has no recording filter, and keeps the recorded rows: --limit counts those rows, and at most 64 pages of 200 sessions are read."
    )]
    Ls(RecordingsLsArgs),
    #[command(
        about = "Show the size, times and completeness of a recording",
        long_about = "Show what the server knows about the recording of a session: its size, its times, whether it has terminal output, whether input was recorded, and whether it is incomplete and why. --json prints the answer of the server unchanged."
    )]
    Show(IdArgs),
    #[command(
        about = "Save the asciicast of a session byte for byte",
        long_about = "Save the asciicast of a session exactly as the server sends it. With --output the file is created with mode 0600 as a temporary file in the same directory and put in place only when the whole recording has arrived, so a failed or interrupted download leaves nothing behind. An existing FILE is replaced only with --force and only when it is a regular file; a symbolic link, a directory or any other kind of file is refused, also when it appears while the recording is downloaded. The download must have exactly the size the manifest announces; a shorter or longer answer is an error and nothing is kept. Without --output the recording goes to standard output, which must not be a terminal, only after it has arrived in full, and at most 512 MiB is taken that way."
    )]
    Download(RecordingDownloadArgs),
    #[command(
        about = "Play the recording of a session on this terminal",
        long_about = "Play the recording of a session on this terminal. The recording is untrusted, so only text, newline, carriage return, tab, backspace and the escape sequences that set colours and attributes, move the cursor, insert, delete or erase are passed; titles, the clipboard, hyperlinks, mode switches, queries to the terminal and every other sequence are dropped. What the user typed is not shown. Ctrl-C stops, and at the end the command resets the colours and shows the cursor."
    )]
    Play(RecordingPlayArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    File,
    Stdout,
    Play,
}

fn buffer_for(expected: u64) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(
        usize::try_from(expected.min(MAX_RECORDING_BYTES)).unwrap_or(0),
    ))
}

fn expected_size(purpose: Purpose, size: u64, playback_limit: u64) -> Result<u64, String> {
    match purpose {
        Purpose::File if size > MAX_FILE_BYTES => Err(format!(
            "the manifest announces {size} bytes, more than the {MAX_FILE_BYTES} bytes (16 GiB) this command saves to a file"
        )),
        Purpose::File => Ok(size),
        Purpose::Stdout if size > MAX_RECORDING_BYTES => Err(format!(
            "the recording is {size} bytes; standard output takes at most {MAX_RECORDING_BYTES} bytes, because they are held in memory until the whole recording has arrived: give --output FILE"
        )),
        Purpose::Stdout => Ok(size),
        Purpose::Play => {
            let cap = playback_limit.min(MAX_RECORDING_BYTES);
            if size > cap {
                Err(format!(
                    "the recording is {size} bytes, more than the {cap} bytes that can be played (the playback limit of the server, at most {MAX_RECORDING_BYTES}); save it with `download --output FILE`"
                ))
            } else {
                Ok(size)
            }
        }
    }
}

pub(super) fn run_ls(context: &AdminContext<'_>, args: &RecordingsLsArgs) -> Outcome {
    let query = Query::new()
        .with_some("user", args.user.clone())
        .with_some("node", args.node.clone())
        .with_some("kind", args.kind.map(SessionKindArg::as_str));
    let recorded = |row: &Value| {
        row.get("recording")
            .and_then(Value::as_str)
            .is_some_and(|state| state != "none")
    };
    let listing = list_kept(
        context,
        SESSIONS_PATH,
        &query,
        Paging::standard("sessions"),
        RECORDING_PAGE_MAX,
        args.limit,
        Some(&recorded),
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_recordings(listing.rows("sessions"), listing.more))
}

fn manifest_path(session: &str) -> String {
    path_of(SESSIONS_PATH, session, "/recording/manifest")
}

pub(super) fn run_show(context: &AdminContext<'_>, args: &IdArgs) -> Outcome {
    let body =
        get(context, &manifest_path(&args.id)).map_err(|err| explained(err, RECORDING_MEANINGS))?;
    if args.json {
        return emit_raw(&body);
    }
    emit(&render_manifest(&args.id, &parse_json(&body)?))
}

fn read_manifest(
    context: &AdminContext<'_>,
    session: &str,
    purpose: Purpose,
) -> Result<(u64, Value), Stop> {
    let body =
        get(context, &manifest_path(session)).map_err(|err| explained(err, RECORDING_MEANINGS))?;
    let manifest = parse_json(&body)?;
    let number = |key: &str| {
        manifest
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(Stop::bad_answer)
    };
    let size = number("raw_bytes")?;
    let limit = number("playback_limit_bytes")?;
    let has_cast = manifest
        .get("has_cast")
        .and_then(Value::as_bool)
        .ok_or_else(Stop::bad_answer)?;
    if !has_cast {
        return Err(Stop::Failed(NO_CAST.to_owned()));
    }
    let expected = expected_size(purpose, size, limit).map_err(Stop::Failed)?;
    Ok((expected, manifest))
}

fn start_watch() -> Result<Watch, Stop> {
    Watch::start().map_err(|err| Stop::Failed(format!("cannot watch for Ctrl-C: {err}")))
}

fn fetch(
    context: &AdminContext<'_>,
    watch: &Watch,
    session: &str,
    purpose: Purpose,
    expected: u64,
    sink: &mut dyn io::Write,
) -> Result<u64, Stop> {
    let suffix = match purpose {
        Purpose::File | Purpose::Stdout => "/recording?download=1",
        Purpose::Play => "/recording",
    };
    let outbox = watch.sender();
    signed_delivery(
        context,
        &path_of(SESSIONS_PATH, session, suffix),
        CAST_ACCEPT,
        RECORDING_DEADLINE,
        move |delivery| outbox.send(Message::Http(delivery)).is_ok(),
    )?;
    watch
        .receive(expected, sink, TOTAL_TIMEOUT)
        .map_err(|err| match err {
            FetchError::Refused(err) => explained(err, RECORDING_MEANINGS),
            FetchError::Interrupted => Stop::Failed(
                match purpose {
                    Purpose::File | Purpose::Stdout => "interrupted: the recording was not saved",
                    Purpose::Play => "interrupted before the playback started",
                }
                .to_owned(),
            ),
            other => Stop::Failed(other.to_string()),
        })
}

fn refuse_terminal_output(stdout_is_terminal: bool, output: Option<&Path>) -> Outcome {
    if output.is_none() && stdout_is_terminal {
        Err(Stop::Usage(DOWNLOAD_TO_TERMINAL.to_owned()))
    } else {
        Ok(())
    }
}

fn require_terminal(stdout_is_terminal: bool) -> Outcome {
    if stdout_is_terminal {
        Ok(())
    } else {
        Err(Stop::Usage(PLAY_NEEDS_TERMINAL.to_owned()))
    }
}

fn save_failed(err: SaveError) -> Stop {
    Stop::Failed(err.to_string())
}

pub(super) fn run_download(
    context: &AdminContext<'_>,
    args: &RecordingDownloadArgs,
    stdout_is_terminal: bool,
) -> Outcome {
    refuse_terminal_output(stdout_is_terminal, args.output.as_deref())?;
    let replace = if args.force {
        Replace::RegularFile
    } else {
        Replace::Never
    };
    let target = match &args.output {
        Some(path) => Some(save::check(path, replace).map_err(|err| Stop::Usage(err.to_string()))?),
        None => None,
    };
    let purpose = if target.is_some() {
        Purpose::File
    } else {
        Purpose::Stdout
    };
    let (expected, _) = read_manifest(context, &args.session, purpose)?;
    let watch = start_watch()?;
    let Some(target) = target else {
        let mut cast = buffer_for(expected);
        fetch(
            context,
            &watch,
            &args.session,
            purpose,
            expected,
            &mut *cast,
        )?;
        return emit_raw(&cast);
    };
    target
        .ensure_room(expected, &save::free_bytes)
        .map_err(save_failed)?;
    let mut pending = target.create().map_err(save_failed)?;
    let fetched = match pending.writer() {
        Ok(file) => fetch(context, &watch, &args.session, purpose, expected, file),
        Err(err) => Err(save_failed(err)),
    };
    let bytes = match fetched {
        Ok(bytes) => bytes,
        Err(stop) => {
            return match pending.discard() {
                Ok(()) => Err(stop),
                Err(discard) => {
                    emit_err(&format!("jaunt: {discard}"))?;
                    Err(stop)
                }
            };
        }
    };
    pending.commit().map_err(save_failed)?;
    let shown = args
        .output
        .as_deref()
        .map(|path| printable(&path.display().to_string()))
        .unwrap_or_default();
    emit_err(&format!(
        "Saved the recording of session {} to {shown} ({bytes} bytes).",
        printable(&args.session)
    ))
}

pub(super) fn run_play(
    context: &AdminContext<'_>,
    args: &RecordingPlayArgs,
    stdout_is_terminal: bool,
) -> Outcome {
    require_terminal(stdout_is_terminal)?;
    let (expected, manifest) = read_manifest(context, &args.session, Purpose::Play)?;
    let mut watch = start_watch()?;
    let mut cast = buffer_for(expected);
    fetch(
        context,
        &watch,
        &args.session,
        Purpose::Play,
        expected,
        &mut *cast,
    )?;
    let mut note = format!(
        "Playing the recording of session {} ({} bytes). Ctrl-C stops.",
        printable(&args.session),
        cast.len()
    );
    if let Some(reason) = incomplete_reason(&manifest) {
        note.push_str(&format!("\nThe recording is incomplete: {reason}."));
    }
    emit_err(&note)?;
    let pace = Pace {
        speed: args.speed,
        idle_limit: args.idle_limit,
    };
    let mut filter = TerminalFilter::new();
    let played = play_through(
        &cast,
        pace,
        &mut io::stdout().lock(),
        &mut watch,
        &mut filter,
    );
    if let Some(notice) = filter.notice() {
        emit_err(&format!("jaunt: {notice}"))?;
    }
    match played {
        Ok(Played::Finished) => Ok(()),
        Ok(Played::Interrupted) => emit_err("jaunt: playback stopped"),
        Err(err) => Err(Stop::Failed(err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        MAX_FILE_BYTES, MAX_RECORDING_BYTES, Purpose, expected_size, refuse_terminal_output,
        require_terminal,
    };
    use crate::admin_cli::Stop;

    #[test]
    fn a_file_takes_any_size_while_memory_and_playback_are_capped() {
        let huge = 4 * MAX_RECORDING_BYTES;
        assert_eq!(expected_size(Purpose::File, huge, 1024), Ok(huge));
        assert_eq!(
            expected_size(Purpose::File, MAX_FILE_BYTES, 1024),
            Ok(MAX_FILE_BYTES)
        );
        assert!(
            expected_size(Purpose::File, MAX_FILE_BYTES + 1, 1024)
                .unwrap_err()
                .contains("16 GiB")
        );
        assert_eq!(
            expected_size(Purpose::Stdout, MAX_RECORDING_BYTES, 1024),
            Ok(MAX_RECORDING_BYTES)
        );
        assert!(
            expected_size(Purpose::Stdout, MAX_RECORDING_BYTES + 1, u64::MAX)
                .unwrap_err()
                .contains("--output")
        );
        assert_eq!(expected_size(Purpose::Play, 1024, 1024), Ok(1024));
        assert!(
            expected_size(Purpose::Play, 1025, 1024)
                .unwrap_err()
                .contains("playback limit")
        );
        assert!(expected_size(Purpose::Play, MAX_RECORDING_BYTES + 1, u64::MAX).is_err());
    }

    #[test]
    fn a_recording_goes_to_a_terminal_only_through_play() {
        assert!(matches!(
            refuse_terminal_output(true, None),
            Err(Stop::Usage(_))
        ));
        assert!(refuse_terminal_output(false, None).is_ok());
        assert!(refuse_terminal_output(true, Some(Path::new("out.cast"))).is_ok());
        assert!(matches!(require_terminal(false), Err(Stop::Usage(_))));
        assert!(require_terminal(true).is_ok());
    }
}

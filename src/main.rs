use std::process::ExitCode;

const COULD_NOT_RUN: u8 = 2;

fn main() -> ExitCode {
    leakproof::cli::run(std::env::args().skip(1)).map_or_else(
        |error| {
            eprintln!("{error}");
            ExitCode::from(COULD_NOT_RUN)
        },
        ExitCode::from,
    )
}

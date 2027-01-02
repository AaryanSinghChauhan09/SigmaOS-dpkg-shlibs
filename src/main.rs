#![forbid(unsafe_code)]

use std::process::ExitCode;

use sigmaos_dpkg_shlibs::{cppfilt, elf, paths};

fn usage() -> &'static str {
    "Usage: sigmaos-dpkg-shlibs <elf-format|is-elf|demangle|library-paths> [VALUE]\n\n\
     Commands:\n\
       elf-format FILE     Print the ABI format for an ELF object\n\
       is-elf FILE         Print whether FILE has an ELF header\n\
       demangle SYMBOL     Demangle a C++ symbol when possible\n\
       library-paths       Print configured library search paths\n\
       --help              Show this help"
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage().to_string());
    };
    if command == "--help" || command == "-h" {
        println!("{}", usage());
        return Ok(());
    }

    match command {
        "elf-format" => {
            let file = args.get(1).ok_or_else(|| usage().to_string())?;
            let format =
                elf::get_format(file).ok_or_else(|| format!("unsupported ELF object: {file}"))?;
            println!("{format}");
        }
        "is-elf" => {
            let file = args.get(1).ok_or_else(|| usage().to_string())?;
            println!("{}", elf::is_elf(file));
        }
        "demangle" => {
            let symbol = args.get(1).ok_or_else(|| usage().to_string())?;
            println!(
                "{}",
                cppfilt::demangle_cpp(symbol).unwrap_or_else(|| symbol.clone())
            );
        }
        "library-paths" => {
            if args.len() != 1 {
                return Err(usage().to_string());
            }
            for path in paths::get_library_paths() {
                println!("{path}");
            }
        }
        _ => return Err(usage().to_string()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "sigmaos-dpkg-shlibs".into());
    match run(&args.collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{}: {error}",
                program.rsplit('/').next().unwrap_or(&program)
            );
            ExitCode::from(2)
        }
    }
}

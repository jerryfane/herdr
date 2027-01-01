use std::ffi::OsStr;
use std::path::Path;
use std::sync::OnceLock;

/// Visible product name, always lower case (also at the start of a sentence).
pub(crate) const PRODUCT_NAME: &str = "herdrup";

/// Default CLI command name when `argv[0]` is unclear.
pub(crate) const DEFAULT_CLI_NAME: &str = "herdr";

/// Credit line acknowledging upstream Herdr.
pub(crate) const UPSTREAM_CREDIT: &str = "herdrup is based on Herdr (Apache-2.0)";

/// Derive the CLI command name from an `argv[0]` value.
///
/// Returns `"herdrup"` when the executable file name (ignoring a `.exe`
/// suffix) is `herdrup`; otherwise defaults to `"herdr"`.
pub(crate) fn cli_name_from_arg0(arg0: Option<&OsStr>) -> &'static str {
    let Some(arg0) = arg0 else {
        return DEFAULT_CLI_NAME;
    };
    let Some(file_name) = Path::new(arg0).file_name().and_then(OsStr::to_str) else {
        return DEFAULT_CLI_NAME;
    };
    let stem = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
        .unwrap_or(file_name);
    if stem.eq_ignore_ascii_case("herdrup") {
        PRODUCT_NAME
    } else {
        DEFAULT_CLI_NAME
    }
}

/// The command name this process was started with (`"herdrup"` or `"herdr"`).
pub(crate) fn cli_name() -> &'static str {
    static CLI_NAME: OnceLock<&'static str> = OnceLock::new();
    *CLI_NAME.get_or_init(|| cli_name_from_arg0(std::env::args_os().next().as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_name_follows_argv0_file_name() {
        assert_eq!(cli_name_from_arg0(None), "herdr");
        assert_eq!(cli_name_from_arg0(Some(OsStr::new(""))), "herdr");
        assert_eq!(cli_name_from_arg0(Some(OsStr::new("herdr"))), "herdr");
        assert_eq!(
            cli_name_from_arg0(Some(OsStr::new("/usr/local/bin/herdr"))),
            "herdr"
        );
        assert_eq!(cli_name_from_arg0(Some(OsStr::new("herdrup"))), "herdrup");
        assert_eq!(
            cli_name_from_arg0(Some(OsStr::new("/usr/local/bin/herdrup"))),
            "herdrup"
        );
        assert_eq!(
            cli_name_from_arg0(Some(OsStr::new("herdrup.exe"))),
            "herdrup"
        );
        assert_eq!(
            cli_name_from_arg0(Some(OsStr::new("HERDRUP.EXE"))),
            "herdrup"
        );
        assert_eq!(
            cli_name_from_arg0(Some(OsStr::new(".herdr-update-123.tmp"))),
            "herdr"
        );
        assert_eq!(cli_name_from_arg0(Some(OsStr::new("herdr-dev"))), "herdr");
    }
}

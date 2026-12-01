//! Library target: path safety and survey-field decoding shared by `wifi-audit` and `wifi-gui`.
pub mod paths;
pub mod survey;
#[cfg(target_os = "macos")]
pub mod live_survey;

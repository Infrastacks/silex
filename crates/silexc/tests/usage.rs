use std::process::Command;

#[test]
fn invalid_arguments_fail_before_reading_input() {
    for args in [
        &["parse", "one.sx", "two.sx"][..],
        &["check", "one.sx", "--ast=json"],
        &["build", "--ast=json", "one.sx"],
        &["build", "one.sx", "--out", "-x"],
        &["build", "one.sx", "--target", "-x"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

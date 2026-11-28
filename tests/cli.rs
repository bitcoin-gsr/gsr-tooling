//! The `gsr` command line.

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn gsr(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gsr"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn data(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn compress_and_unroll() {
    let input = data("sample2.hex");
    let out = gsr(&["compress"], input.as_bytes());
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout.clone()).unwrap(), data("sample2.out.hex"));
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(summary.contains("\"output_bytes\": 1706"), "{summary}");
    let unrolled = gsr(&["unroll", "-"], &out.stdout);
    assert_eq!(String::from_utf8(unrolled.stdout).unwrap(), input); // sample2 has no macros of its own
}

/// With the varops of the spend, macros are chosen for its weight.
#[test]
fn compress_for_the_weight_of_a_spend() {
    let input = data("sample2.hex");
    // a spend that its varops limit: fewer macros, more bytes, less weight than the 2,105 of the smallest script
    let out = gsr(&["compress", "--varops", "20000000"], input.as_bytes());
    let summary = String::from_utf8(out.stderr).unwrap();
    for field in ["\"output_bytes\": 2077", "\"declarations\": 6", "\"unrolling_charge\": 152168", "\"weight\": 2080"] {
        assert!(summary.contains(field), "{summary}");
    }
    let unrolled = gsr(&["unroll"], &out.stdout);
    assert_eq!(String::from_utf8(unrolled.stdout).unwrap(), input);
    // one that its size limits gets the smallest script
    let out = gsr(&["compress", "--varops", "1000000", "--weight", "5000"], input.as_bytes());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), data("sample2.out.hex"));
    assert!(String::from_utf8(out.stderr).unwrap().contains("\"weight\": 6709"));
    // without macros where the varops are far above the size
    let out = gsr(&["compress", "--varops", "100000000"], input.as_bytes());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), input);
    assert!(!gsr(&["compress", "--weight", "5"], input.as_bytes()).status.success());
}

#[test]
fn info_prints_json() {
    let out = gsr(&["info", "--bounds"], data("sample2.out.hex").as_bytes());
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    for field in ["\"bytes\": 1706", "\"unrolling_charge\": 543968", "\"lz_bound\": 1176"] {
        assert!(text.contains(field), "{text}");
    }
}

#[test]
fn rejects_bad_input() {
    let out = gsr(&["info"], b"0g");
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("not a hex digit"));
    let out = gsr(&["info"], b"d1 00"); // a reference without declarations
    assert!(String::from_utf8(out.stderr).unwrap().contains("undeclared macro"));
}

#[test]
fn check_reports_and_exits() {
    let out = gsr(&["check"], data("sample2.out.hex").as_bytes());
    assert_eq!(out.status.code(), Some(1)); // a fragment: it leaves 600 items on the stack
    assert!(String::from_utf8(out.stdout).unwrap().contains("error[stack-unsatisfiable]"));
    let out = gsr(&["check", "--json"], b"0105 75 51"); // a non-minimal push
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    for field in
        ["\"decoding\": \"well-formed\"", "\"warnings\": 1", "\"rule\": \"non-minimal-push\"", "\"witness_items\": [0]"]
    {
        assert!(text.contains(field), "{text}");
    }
    assert_eq!(gsr(&["check", "--deny", "warnings"], b"0105 75 51").status.code(), Some(1));
    assert_eq!(gsr(&["check", "--deny", "lints"], b"d00193 d100").status.code(), Some(1)); // a single-use macro
    assert_eq!(gsr(&["check", "--deny", "warnings"], b"d00193 d100").status.code(), Some(0));
}

#[test]
fn anchor_rewrites_or_refuses() {
    let out = gsr(&["anchor", "--min-depth", "2"], b"52 79 77 77 77");
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "74519479777777");
    assert!(String::from_utf8(out.stderr).unwrap().contains("\"witness_items\": 3"));
    let out = gsr(&["anchor"], b"63 75 67 6d 68 51"); // two or three witness items
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("different stack depths"));
}

#[test]
fn anchor_chooses_the_threshold() {
    let out = gsr(&["anchor"], b"52 79 77 77 77"); // no read 192 deep: not anchoring is smallest
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "5279777777");
    let summary = String::from_utf8(out.stderr).unwrap();
    for field in ["\"min_depth\": null", "\"compressed_bytes\": 5", "\"tried\": {\"none\": 5, \"512\": 5"] {
        assert!(summary.contains(field), "{summary}");
    }
    let out = gsr(&["anchor", "--min-depth", "2"], b"52 79 77 77 77");
    assert!(String::from_utf8(out.stderr).unwrap().contains("\"min_depth\": 2"));
    assert!(!gsr(&["anchor", "--min-depth", "deep"], b"51").status.success());
}

#[test]
fn analysis_commands() {
    let out = gsr(&["disasm"], b"d00151 d100 0105");
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "; 7 bytes = declarations (1, 3 bytes) + main script (4 bytes)\nmacro0 @0 (1 bytes)\n       2  1\nmain @3\n       3  call0\n       5  0x05\n"
    );
    let dir = std::env::temp_dir().join(format!("gsr-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (plain, labels) = (dir.join("plain.hex"), dir.join("labels.txt"));
    std::fs::write(&plain, "5279777777").unwrap();
    std::fs::write(&labels, "# start end label\n0 2 the read\n2 5 nips\n").unwrap();
    let args = ["attribute", "--plain", plain.to_str().unwrap(), "--labels", labels.to_str().unwrap()];
    let out = gsr(&args, b"d003745194 d100 79777777");
    let text = String::from_utf8(out.stdout).unwrap();
    for field in ["\"bytes\": 11", "\"label\": \"the read\"", "\"main_bytes\": 3.0, \"declaration_bytes\": 5.0"] {
        assert!(text.contains(field), "{text}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
    let x = |n: u8| format!("01{n:02x} 79 939393939393");
    let script = format!("{} 76 {} 7c {} 7d {} 82", x(20), x(21), x(22), x(23));
    let out = gsr(&["near-duplicates", "--json"], script.as_bytes());
    let text = String::from_utf8(out.stdout).unwrap();
    for field in ["\"saving\": 6", "\"count\": 4", "\"step\": 1", "\"occurrences\": [0, 10, 20, 30]"] {
        assert!(text.contains(field), "{text}");
    }
}

#[test]
fn schedule_writes_and_verifies() {
    let program = b"in a b\nout c b\nc = a b : CAT SHA256\n";
    let out = gsr(&["schedule", "--asm", "--beam", "50"], program);
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "TUCK CAT SHA256 SWAP\n");
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(
        summary
            .contains("\"bytes\": 4, \"operations\": 1, \"plain_bytes\": 5, \"varops\": 2116, \"tried\": {\"50\": 4}"),
        "{summary}"
    );
    let out = gsr(&["schedule", "--beam", "50,100"], program);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "7d7ea87c\n");
    let dir = std::env::temp_dir().join(format!("gsr-cli-schedule-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("script.hex");
    for (hex, verdict) in [("7d7ea87c", "\"verified\": true"), ("7ea8", "leaves the stack [c], not [c b]")] {
        std::fs::write(&script, hex).unwrap();
        let out = gsr(&["schedule", "--verify", script.to_str().unwrap()], program);
        assert_eq!(out.status.success(), hex.len() == 8);
        assert!(String::from_utf8(out.stderr).unwrap().contains(verdict));
    }
    std::fs::remove_dir_all(&dir).unwrap();
    let out = gsr(&["schedule", "--trace", "--beam", "50"], program);
    let listing = "        a b\nTUCK    b a b\nCAT     b CAT(a, b)\nSHA256  b c\nSWAP    c b\n";
    assert_eq!(String::from_utf8(out.stdout).unwrap(), listing);
    // for the fewest varops: a byte more, 545 varops fewer
    let permuted = b"in a:8 b:32 c:1 d:20 e:40\nout e a b d c a e b\n";
    for (cost, script, summary) in [
        ("bytes", "DUP 2ROT 2ROT SWAP 2OVER 6 ROLL SWAP\n", "\"bytes\": 8, "),
        ("varops", "DUP ROT 2ROT ROT 2ROT TOALTSTACK 2OVER FROMALTSTACK SWAP\n", "\"bytes\": 9, "),
    ] {
        let out = gsr(&["schedule", "--asm", "--cost", cost], permuted);
        assert_eq!(String::from_utf8(out.stdout).unwrap(), script);
        let varops = if cost == "bytes" { "\"varops\": 8111" } else { "\"varops\": 7566" };
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(summary) && stderr.contains(varops), "{stderr}");
    }
    let out = gsr(&["schedule"], b"in a\nout b\nb = a : DEPTH ADD\n");
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("line 3: byte 0: OP_DEPTH depends on more than its operands"));
}

#[test]
fn build_writes_a_checked_leaf() {
    let source = b"param K\nin x[3] acc\nout acc\nfor item in x:\n    acc = acc item K : ADD ADD\n";
    let out = gsr(&["build", "--param", "K=5", "--beam", "50"], source);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let script = String::from_utf8(out.stdout).unwrap();
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(summary.contains(&format!(
        "\"bytes\": {}, \"plain_bytes\": 12, \"unrolling_charge\": 0, \"weight\": null, \"operations\": 4",
        script.trim().len() / 2
    )));
    assert!(summary.contains("\"witness\": [\"x[2]\", \"x[1]\", \"x[0]\", \"acc\"]"), "{summary}");
    assert!(summary.contains("\"blocks\": [{\"line\": 4, \"rounds\": 3, \"bytes\": 4}]"), "{summary}");
    assert!(summary.contains("\"errors\": 0") && summary.contains("\"witness_items\": [4]"), "{summary}");
    let out = gsr(&["build", "--param", "K=5", "--beam", "50", "--plain"], source);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "7c5593937c5593937c559393\n");
    let out = gsr(&["build", "--param", "K=5", "--beam", "50", "--program"], source);
    let program = "in x'3 x'2 x acc | \nout acc'4 | \nK = : 5\nacc'2 = acc x K : ADD ADD\n\
                   acc'3 = acc'2 x'2 K : ADD ADD\nacc'4 = acc'3 x'3 K : ADD ADD\n";
    assert_eq!(String::from_utf8(out.stdout).unwrap(), program);
    let out = gsr(&["build", "--param", "K=5", "--beam", "50", "--trace"], source);
    let listing = String::from_utf8(out.stdout).unwrap();
    assert!(listing.starts_with("      x'3 x'2 x acc\nSWAP  x'3 x'2 acc x\n5     x'3 x'2 acc x K\n"), "{listing}");
    let out = gsr(&["build"], source);
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("line 1: param K has no value"));
    let out = gsr(&["build", "--param", "K"], source);
    assert!(String::from_utf8(out.stderr).unwrap().contains("--param K: expected NAME=VALUE"));
}

/// A source with a sub and hints: the summary lists the hints among the witness items and the sub with its
/// calls; `--program` writes the program with `hint` lines and the sub inlined, which `gsr schedule` takes.
#[test]
fn build_with_subs_and_hints() {
    let source = b"sub check(a, b) -> r:\n    hint q:8\n    r = a b q : CAT CAT SHA256\n\n\
                   in x y\nout z\nhint h\nu = check(x, y)\nv = check(u, h)\nz = v : SHA256\n";
    let out = gsr(&["build", "--beam", "50"], source);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(
        summary.contains("\"subs\": [{\"name\": \"check\", \"bytes\": 4, \"calls\": 2, \"way\": \"shared\"}]"),
        "{summary}"
    );
    assert!(summary.contains("\"witness_items\": [5]"), "{summary}");
    for name in ["\"h\"", "\"q\"", "\"q'2\""] {
        assert!(summary.split("\"witness_sizes\"").next().unwrap().contains(name), "{summary}");
    }
    let program = gsr(&["build", "--program"], source).stdout;
    let text = String::from_utf8(program.clone()).unwrap();
    assert_eq!(
        text,
        "in x y | \nout z | \nhint h\nhint q:8\nr = x y q : CAT CAT SHA256\nhint q'2:8\n\
         r'2 = r h q'2 : CAT CAT SHA256\nz = r'2 : SHA256\n"
    );
    let out = gsr(&["schedule", "--beam", "50"], &program);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let listing = String::from_utf8(gsr(&["build", "--beam", "50", "--trace"], source).stdout).unwrap();
    assert!(listing.starts_with("              x y h q q'2\nTOALTSTACK    x y h q | q'2\n"), "{listing}");
}

#[test]
fn asm_reads_what_schedule_writes() {
    let out = gsr(&["asm"], b"TUCK CAT SHA256 SWAP  # one step\n0x0011 \"leaf\" 17 OP_ADD\n");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "7d7ea87c020011046c6561660111".to_string() + "93\n");
    let out = gsr(&["asm"], b"TUCK KAT");
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("KAT: not an opcode"));
    // an empty script fails the check
    let out = gsr(&["check"], b"");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stdout).unwrap().contains("error[empty-script] byte 0"));
}

#[test]
fn asm_takes_numbers_of_any_size() {
    // 2^64 + 12288 and 2^64 - 1
    let out = gsr(&["asm"], b"18446744073709563904 18446744073709551615");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "0900300000000000000108ffffffffffffffff\n");
}

/// A program above the limits of the search (128 operations) is scheduled by the greedy scheduler.
#[test]
fn schedule_takes_programs_of_any_length() {
    let mut program = String::from("in prefix n0\nout prefix n65\n");
    for i in 0..65 {
        program += &format!("a{i} = prefix n{i} : CAT\nn{} = a{i} : SHA256\n", i + 1);
    }
    let out = gsr(&["schedule"], program.as_bytes());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(
        summary.contains("\"operations\": 130, \"plain_bytes\": 262") && summary.contains("\"tried\": {}"),
        "{summary}"
    );
    let dir = std::env::temp_dir().join(format!("gsr-cli-greedy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("script.hex");
    std::fs::write(&script, out.stdout).unwrap();
    let out = gsr(&["schedule", "--verify", script.to_str().unwrap()], program.as_bytes());
    assert!(out.status.success() && String::from_utf8(out.stderr).unwrap().contains("\"verified\": true"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--greedy` schedules a small program as a large one is, to compare with the search.
#[test]
fn schedule_greedy_on_request() {
    let program = b"in node sibling pos | root\nout parent pos2 | root\nbit = pos : 2 MOD\n\
                    pair = node sibling bit : ROLL CAT\nparent = pair : SHA256\npos2 = pos : 1 RSHIFT\n";
    let out = gsr(&["schedule", "--asm", "--greedy"], program);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "ROT ROT 2 PICK 2 MOD ROLL CAT SHA256 SWAP 1 RSHIFT\n");
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(
        summary.contains("\"bytes\": 12, \"operations\": 4, \"plain_bytes\": 18, ")
            && summary.contains("\"tried\": {}")
    );
    let out = gsr(&["schedule", "--asm"], program);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "DUP TOALTSTACK 2 MOD ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT\n");
    assert!(!gsr(&["schedule", "--greedy", "--beam", "50"], program).status.success());
}

/// A program with hints: the summary lists them in the order the script reads them, and `--verify` and `--trace`
/// take the script with `--hints` in that order, and only then.
#[test]
fn schedule_places_hints() {
    let program = b"in a:8 b:8\nout c\nhint q:8 r:<256\np = a b : MUL\nt = q b : MUL\nu = t r : ADD\n\
                    = u p : EQUALVERIFY\nc = q r : CAT\n";
    let out = gsr(&["schedule", "--beam", "300"], program);
    let summary = String::from_utf8(out.stderr).unwrap();
    assert!(summary.contains("\"tried\": {\"300\": 11}, \"hints\": [\"q\", \"r\"], \"seconds\""), "{summary}");
    let dir = std::env::temp_dir().join(format!("gsr-cli-hints-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("script.hex");
    std::fs::write(&script, out.stdout).unwrap();
    let verify = |hints: &[&str]| gsr(&[&["schedule", "--verify", script.to_str().unwrap()], hints].concat(), program);
    let out = verify(&["--hints", "q,r"]);
    assert!(out.status.success() && String::from_utf8(out.stderr).unwrap().contains("\"verified\": true"));
    let out = verify(&["--hints", "q,r", "--trace"]);
    assert!(String::from_utf8(out.stdout).unwrap().starts_with("              a b | r q\nFROMALTSTACK  a b q | r\n"));
    let out = verify(&[]);
    assert!(!out.status.success() && String::from_utf8(out.stderr).unwrap().contains("place them first"));
    assert!(!verify(&["--hints", "r,q"]).status.success());
    std::fs::remove_dir_all(&dir).unwrap();
}

// Exercise the pinned KBoot CLI auditor over the real project tree.
import std;
import os;
import kboot_cli;

fn test_broker_architecture() {
    assert(file_exists("k.kcl") && file_exists("src/application/broker_runtime.k"));
    var report: u8[>..] = [];
    let clean = kboot_cli::run_audit(".", false, report);
    write_stdout(report[..]);
    assert(clean);
}

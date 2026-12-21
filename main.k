// KMQ — 100% Pure-K High-Assurance Equivalent of Apache Iggy
import os;
import src.interfaces.cli;

fn main() {
    let argv = args();
    exit(cli::main_cli(argv[..]) as! i32);
}

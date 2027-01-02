# State of Local AI Audit, January 2027

The data of the report at [`site/reports/2027-01/`](../../site/reports/2027-01/index.html), published at <https://ultra-supara.github.io/SIGIL/reports/2027-01/>. SIGIL audited ten Ollama models, a running Ollama v0.40.26, and the files of v0.30.7.

It replaces the June 2026 report, which used SIGIL 0.1. That report is in the git history at [`a1495fe`](https://github.com/ultra-supara/SIGIL/tree/a1495fe/reports/2026-h1). Its five AI-BOMs are now test fixtures in [`crates/sigil-model/tests/fixtures/aibom-v1/`](../../crates/sigil-model/tests/fixtures/aibom-v1), and `report.py` compares the new files with them.

## Files

| File | What it is |
|---|---|
| `models.txt` | The models, and the rule that chose them |
| `library.tsv` | The 60 most-pulled families of `ollama.com/library` on 2027-01-02 |
| `audit.sh` | Downloads Ollama and the models, runs SIGIL, and runs the three fault controls |
| `install-only.toml` | The policy for auditing an unpacked release without a model store |
| `sessions/*.json.gz` | The SIGIL sessions, the evidence for every result |
| `environment.json` | The SIGIL commit, archive checksums and machine |
| `report.py`, `page.html` | Build `summary.json` and the report page from `sessions/` |

## Check the report

```bash
python3 -I reports/2027-01/report.py check    # summary.json and the page match sessions/
gunzip -k reports/2027-01/sessions/deployment.json.gz
cargo run --locked -q -p sigil-cli -- session verify reports/2027-01/sessions/deployment.json
```

`session verify` recomputes the verdict from the recorded facts. The sessions `install-v0.30.7` and `control-library` also need `--policy reports/2027-01/install-only.toml`.

To run the audit again, run `audit.sh` as root, then `report.py collect /opt/sigil-audit`. Tags move, so a later run can pull other files.

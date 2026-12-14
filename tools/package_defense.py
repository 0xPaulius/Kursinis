"""Parengia savarankišką demonstracijos ZIP iš versijuojamų programos failų."""
from pathlib import Path
from subprocess import check_output
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "Bakalauras.zip"

# Ribotas sąrašas apsaugo nuo vietinių nustatymų, sertifikatų ar duomenų įtraukimo.
FILES = {
    "gynimas/README.md": "README.md",
    "compose.gynimas.yaml": "compose.yaml",
    "gynimas/patikra.py": "gynimas/patikra.py",
}
SOURCES = (
    "config/syslog-ng/syslog-ng.conf",
    "config/alloy/collector.alloy",
    "config/loki/loki.yml",
    "config/grafana/",
    "dashboard/Dockerfile",
    "dashboard/.dockerignore",
    "dashboard/requirements.txt",
    "dashboard/app/",
    "anomaly-detector/.dockerignore",
    "anomaly-detector/requirements.txt",
    ":(glob)anomaly-detector/*.py",
)


def main() -> None:
    tracked = check_output(["git", "ls-files", "-z", "--", *SOURCES], cwd=ROOT).decode().split("\0")
    entries = {**FILES, **{name: name for name in tracked if name}}
    # Į archyvą dedamas tik vykdymo etapas, be laboratorinio vertinimo priklausomybių.
    runtime, marker, _ = (ROOT / "anomaly-detector/Dockerfile").read_text().partition("\nFROM runtime AS eval")
    if not marker or "AS runtime" not in runtime:
        raise ValueError("Patikrinkite detektoriaus Dockerfile etapus")
    tmp = ARCHIVE.with_suffix(".zip.tmp")
    with ZipFile(tmp, "w", compression=ZIP_DEFLATED) as archive:
        for source, dest in entries.items():
            path = ROOT / source
            if path.is_symlink() or not path.is_file():
                raise ValueError(source)
            archive.write(path, f"Bakalauras/{dest}")
        archive.writestr("Bakalauras/anomaly-detector/Dockerfile", runtime.rstrip() + "\n")
    tmp.replace(ARCHIVE)
    print(ARCHIVE)


if __name__ == "__main__":
    main()

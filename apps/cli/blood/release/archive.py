"""Create the two-file Blood archive with reproducible headers on BSD and GNU hosts."""
import gzip
import sys
import tarfile
from pathlib import Path


def archive(folder):
    folder = folder.resolve(strict=True)
    with folder.with_name(folder.name + ".tar.gz").open("xb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                # Keep build paths, uid, gid, names and dates off the archive.
                directory = tarfile.TarInfo(folder.name)
                directory.type, directory.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(directory)
                for name, mode in [("vaultly", 0o755), ("THIRD-PARTY-NOTICES.txt", 0o644)]:
                    path = folder / name
                    if path.is_symlink() or not path.is_file():
                        raise ValueError(f"Expected a regular file for {name}")
                    info = tarfile.TarInfo(f"{folder.name}/{name}")
                    info.mode, info.size = mode, path.stat().st_size
                    with path.open("rb") as source:
                        tar.addfile(info, source)


if __name__ == "__main__":
    archive(Path(sys.argv[1]))

"""Planted for the pull request check. Deliberately unsafe; never deployed."""
import subprocess
import sys


def run(cmd: str) -> str:
    # Shell injection on purpose: a scanner should flag this line.
    return subprocess.check_output(cmd, shell=True, text=True)


if __name__ == "__main__":
    print(run(sys.argv[1]))

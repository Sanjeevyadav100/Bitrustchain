"""Generate a complete 500-vehicle SUMO trace without early encounter truncation.

Requires SUMO's ``randomTrips.py`` and ``sumo`` to be available on PATH.
"""
import argparse
import subprocess
from pathlib import Path
import xml.etree.ElementTree as ET


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--network", default="sim/campus_500.net.xml")
    parser.add_argument("--routes", default="sim/campus_500.rou.xml")
    parser.add_argument("--fcd", default="sim/fcd_500.xml")
    args = parser.parse_args()
    for path in (args.network,):
        if not Path(path).exists(): raise FileNotFoundError(path)
    subprocess.run(["/usr/share/sumo/tools/randomTrips.py", "-n", args.network, "-r", args.routes,
                    "-e", "500", "-p", "1", "--seed", "42"], check=True)
    subprocess.run(["sumo", "-n", args.network, "-r", args.routes,
                    "--end", "5000", "--fcd-output", args.fcd], check=True)
    ids = {vehicle.get("id") for vehicle in ET.parse(args.fcd).getroot().iter("vehicle")}
    if len(ids) != 500:
        raise RuntimeError(f"Generated {len(ids)} vehicle IDs, expected 500; do not run evaluation.")
    print(f"Generated and verified {len(ids)} vehicle IDs in {args.fcd}.")


if __name__ == "__main__": main()

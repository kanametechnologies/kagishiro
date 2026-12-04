"""Launch a visible browser with deployment-specific trust in a dedicated Windows profile."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from firefox_trust import install
from stack import Stack, leaf_pin


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("browser",choices=("chrome","firefox"))
    p.add_argument("--project",required=True)
    a=p.parse_args()
    stack=Stack(os.environ["KAGISHIRO_LOCAL_IMAGE"],18443)
    stack.project=a.project
    trust=stack.admin("trust")
    pin=leaf_pin(trust,18443)
    home=Path(os.environ["LOCALAPPDATA"])/"KagishiroTrial"/trust["deployment"]/a.browser
    home.mkdir(parents=True,exist_ok=True)
    print(json.dumps({k:trust[k] for k in ("deployment","url","caSha256")},indent=2))
    programs=Path(os.environ["ProgramFiles"])
    if a.browser=="chrome":
        subprocess.Popen([str(programs/"Google/Chrome/Application/chrome.exe"),"--user-data-dir="+str(home),
                          "--no-first-run","--ignore-certificate-errors-spki-list="+pin,trust["url"]])
    else:
        binary=programs/"Mozilla Firefox/firefox.exe"
        install(home,binary,trust["caPem"])
        subprocess.Popen([str(binary),"--no-remote","--profile",str(home),trust["url"]])


if __name__=="__main__":
    main()

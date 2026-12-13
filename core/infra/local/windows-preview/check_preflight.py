"""Offline fault fixtures for unavailable/wrong Docker APIs and low disk space."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from check_gui import window_action, docker
import owner


def main():
    p = argparse.ArgumentParser()
    p.add_argument("setup", type=Path)
    p.add_argument("existing_home", type=Path, help="isolated existing test installation")
    p.add_argument("result", type=Path)
    args = p.parse_args()
    exe, home = args.setup.resolve(), args.existing_home.resolve()
    project = json.loads((home / "preview.json").read_bytes())["project"]
    def snapshot():
        view = {f"{scope}/{kind}":docker(*command, "--filter", "label=com.docker.compose.project="+scope).splitlines()
                for scope in (project, project+"-backup") for kind,command in
                (("running",("ps","-q")), ("volumes",("volume","ls","-q")), ("networks",("network","ls","-q")))}
        settings=json.loads(subprocess.check_output(["rdctl", "list-settings"], encoding="utf-8"))
        view["engineSetting"]=settings["containerEngine"]["name"]
        view["engineId"]=docker("info","--format","{{.ID}}")
        return view
    before = snapshot()
    output = {}
    with tempfile.TemporaryDirectory() as work:
        # The fixture implements read-only host queries. Refuse any Docker mutation.
        src = Path(work) / "api.cs"
        src.write_text(r'''
using System;
class ReadOnlyApi {
    static int Main(string[] a) {
        string q=String.Join(" ",a);
        if(q=="context show"){Console.WriteLine("default");return 0;}
        if(q=="context inspect default"){Console.WriteLine("[{\"Endpoints\":{\"docker\":{\"Host\":\"npipe:////./pipe/docker_engine\"}}}]");return 0;}
        if(q=="list-settings") {Console.WriteLine("{\"containerEngine\":{\"name\":\"moby\"}}");return 0;}
        if(q.StartsWith("--context default info --format")) {
            if(Environment.GetEnvironmentVariable("WREL_QA_CASE")=="unavailable")return 1;
            Console.WriteLine("Different engine|linux|x86_64"); return 0;
        }
        throw new Exception("fixture rejected unexpected command "+q);
    }
}''', encoding="ascii")
        from shutil import copyfile
        docker_fixture = Path(work) / "docker.exe"
        csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        subprocess.run([csc, "/nologo", "/out:"+str(docker_fixture), src], check=True)
        copyfile(docker_fixture, Path(work) / "rdctl.exe")
        for name, expected in (("unavailable","未就緒"), ("wrongEngine","Moby 引擎")):
            env = {**os.environ, "PATH":str(work)+os.pathsep+os.environ["PATH"], "WREL_QA_CASE":name}
            record = window_action(exe, home, "安裝 / 重試", "install", False, env)
            if expected not in record["displayed"]:
                raise ValueError(record["displayed"])
            output[name] = dict(method="real installer GUI with isolated read-only Docker response fixture",
                                observation=record)
    with patch.object(owner.shutil, "disk_usage", return_value=type("Usage", (), {"free":owner.MIN_SPACE-1})()):
        try:
            owner.check_space(home)
        except owner.Prerequisite as exc:
            output["lowDisk"] = dict(method="production Python space check with injected free bytes", available=owner.MIN_SPACE-1,
                                     threshold=owner.MIN_SPACE, message=str(exc), realDiskFilled=False)
        else:
            raise ValueError("low disk was accepted")
    after=snapshot()
    assert before==after
    args.result.write_text(json.dumps(dict(cases=output, before=before, after=after), indent=2, ensure_ascii=False)+"\n",encoding="utf8")


if __name__ == "__main__":
    main()

"""Retained setup lifecycle. Only operate on the two registered Compose projects."""
import json

import control


SOURCE = ("backend", "gateway", "receiver", "sms", "email")
BACKUP = ("destination", "reader", "worker", "snapshot")


def inspect_owned(project, name, expected):
    call = control.binding.stack.call
    match = "label=com.docker.compose.project=" + name
    ids = call(project.docker + ["ps", "-aq", "--filter", match]).splitlines()
    containers = json.loads(call(project.docker + ["inspect", *ids])) if ids else []
    roles = {}
    for info in containers:
        labels = info["Config"]["Labels"]
        role = labels.get("com.docker.compose.service")
        if (role not in expected or role in roles or labels.get("com.docker.compose.project") != name
                or info["Image"] != control.binding.stack.DIGEST):
            raise ValueError("發現不屬於此部署的服務，已停止維護。")
        roles[role] = labels["com.docker.compose.config-hash"]
    names = call(project.docker + ["volume", "ls", "-q", "--filter", match]).splitlines()
    volumes = json.loads(call(project.docker + ["volume", "inspect", *names])) if names else []
    return roles, {v["Name"]: {"role": v["Labels"]["com.docker.compose.volume"],
                              "created": v["CreatedAt"]} for v in volumes}


def source_command(home, project, binaries):
    state = home / "state"
    if (state / "management-public.json").exists():
        import enrollment
        return enrollment.compose(home, project, binaries.parent)
    return lambda *args: control.compose(project, binaries, *args)


def volumes(home, project, backup):
    return {name: inspect_owned(project, name, roles)[1] for name, roles in (
        (project.c["project"], SOURCE), (backup.c["project"], BACKUP))}


def check_volume_pin(home, project, backup, require=False):
    file = home / "retained-volumes.json"
    actual = volumes(home, project, backup)
    if file.exists():
        if json.loads(file.read_bytes()) != actual:
            raise ValueError("已登記的保留卷不存在或識別不同，請先檢查原卷。")
    elif require:
        raise ValueError("缺少卷清冊，請先以同一版本安裝或重試。")
    return actual


def check_graph(project, name, roles, compose):
    observed, _ = inspect_owned(project, name, roles)
    if observed:
        hashes = dict(line.split() for line in compose("config", "--hash", "*").splitlines())
        if any(hashes.get(role) != value for role, value in observed.items()):
            raise ValueError("現有服務與本安裝的配置不符，已停止維護。")


def retain_up(home, project, binaries, backup, recreate=False):
    pinned = home / "retained-volumes.json"
    check_volume_pin(home, project, backup, require=recreate)
    project.preflight()
    source = source_command(home, project, binaries)
    if pinned.exists():
        check_graph(project, project.c["project"], SOURCE, source)
        check_graph(project, backup.c["project"], BACKUP, backup.run)
    flags = ("--force-recreate",) if recreate else ()
    # Keep the old backup volume/role identities available to the management overlay.
    backup.run("up", "-d", *flags, "--wait", "--wait-timeout", "90", *BACKUP)
    source("up", "-d", *flags, "--wait", "--wait-timeout", "90", *SOURCE)
    if not pinned.exists():
        actual = volumes(home, project, backup)
        if project.c["volume"] not in actual[project.c["project"]] or backup.c["archiveVolume"] not in actual[backup.c["project"]]:
            raise ValueError("本安裝的資料卷或異構備份卷缺失。")
        temp = pinned.with_suffix(".new")
        temp.write_text(json.dumps(actual, sort_keys=True), encoding="utf8")
        temp.replace(pinned)
    check_volume_pin(home, project, backup, require=True)


def start(home, project, binaries, backup):
    retain_up(home, project, binaries, backup)


def rebuild(home, project, binaries, backup):
    retain_up(home, project, binaries, backup, recreate=True)


def uninstall(home, project, binaries, backup):
    # Home lock is held by the caller. Check both projects before touching either.
    before = check_volume_pin(home, project, backup, require=True)
    source = source_command(home, project, binaries)
    check_graph(project, project.c["project"], SOURCE, source)
    check_graph(project, backup.c["project"], BACKUP, backup.run)
    source("down", "--timeout", "10")
    backup.run("down", "--timeout", "10")
    if before != check_volume_pin(home, project, backup, require=True):
        raise ValueError("保留卷與解除安裝前清冊不同。")
    return {"project": project.c["project"], "deployment": project.c["identity"]["deployment"],
            "vault": project.c["vault"], "sourceVolume": project.c["volume"],
            "backupVolume": backup.c["archiveVolume"], "retainedVolumes": before}

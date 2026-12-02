"""One disposable stack per process. Management commands are available only on inherited pipes."""
import json
import sys

from stack import Application, Denial, Refusal


def reply(ok, **fields):
    print(json.dumps({"ok": ok, **fields}, ensure_ascii=True, separators=(",", ":")), flush=True)


def main():
    if not __debug__:
        raise SystemExit("run the synthetic fixture with enabled assertions")
    with Application() as app:
        for line in sys.stdin:
            try:
                message = json.loads(line)
                if message.get("op") == "stop":
                    reply(True, value={"stopping": True})
                    break
                reply(True, value=app.dispatch(message))
            except (KeyError, TypeError, ValueError, AssertionError, Denial, Refusal) as error:
                reason = str(error) if isinstance(error, (Denial, Refusal)) else type(error).__name__
                reply(False, error=reason)


if __name__ == "__main__":
    main()

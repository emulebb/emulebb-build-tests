"""Closed diagnostic projection for Android subprocess failures."""
import errno
import re
import subprocess
import threading
from .bounded_process_output import AsyncBinaryCapture


APK_INSTALL_REASONS = {
    "INSTALL_FAILED_UPDATE_INCOMPATIBLE": "apk-update-incompatible",
    "INSTALL_FAILED_VERSION_DOWNGRADE": "apk-version-downgrade",
    "INSTALL_FAILED_INSUFFICIENT_STORAGE": "apk-insufficient-storage",
    "INSTALL_FAILED_INVALID_APK": "apk-invalid",
    "INSTALL_FAILED_NO_MATCHING_ABIS": "apk-no-matching-abis",
    "INSTALL_FAILED_USER_RESTRICTED": "apk-user-restricted",
    "INSTALL_FAILED_UID_CHANGED": "apk-uid-changed",
    "INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES": "apk-inconsistent-certificates",
}


class AdbOperationFailure(RuntimeError):
    """Keep an actionable category without retaining argv or native output."""
    def __init__(self, arguments, *, exit_code=None, stderr=None, error=None, output_bound=False, message=None):
        operation = {("shell", "mkdir"): "shell-mkdir", ("shell", "chmod"): "shell-chmod",
                     ("shell", "sha256sum"): "shell-sha256", ("shell", "cat"): "shell-cat",
                     ("shell", "sh"): "shell-script", ("shell", "input"): "shell-input",
                     ("shell", "dumpsys"): "shell-dumpsys", ("exec-out", "cat"): "binary-read"}.get(tuple(arguments[:2]))
        operation = operation or {"push": "push", "forward": "forward", "install": "install"}.get(arguments[0], "device-command")
        command = tuple(arguments[:3])
        if command == ("shell", "wm", "size") and len(arguments) == 3:
            operation = "shell-wm-size"
        elif (command == ("shell", "rm", "-f") and len(arguments) == 4
              and isinstance(arguments[3], str)
              and re.fullmatch(r"/data/local/tmp/emulebb-apk-ui-[0-9a-f]{32}\.xml", arguments[3])):
            operation = "shell-ui-snapshot-cleanup"
        elif command == ("shell", "uiautomator", "dump"):
            operation = "shell-uiautomator-dump"
        reason = "unclassified-command-failure"
        if output_bound:
            reason = "output-bound-exceeded"
        elif isinstance(error, subprocess.TimeoutExpired):
            reason = "command-timeout"
        elif isinstance(error, OSError):
            reason = {errno.EACCES: "permission-denied", errno.EPERM: "operation-not-permitted",
                      errno.ENOENT: "missing-file", errno.EEXIST: "already-exists", errno.ENOSPC: "no-space",
                      errno.ECONNRESET: "connection-reset", errno.ETIMEDOUT: "command-timeout"}.get(error.errno, "unclassified-os-error")
        elif stderr:
            text = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr
            install_code = re.search(r"\bFailure \[(INSTALL_[A-Z_]+)(?=[:\]])", text) if operation == "install" else None
            if install_code and install_code[1] in APK_INSTALL_REASONS:
                reason = APK_INSTALL_REASONS[install_code[1]]
            else:
                text = text.lower()
                for phrase, category in (("permission denied", "permission-denied"), ("file exists", "already-exists"),
                        ("no such file or directory", "missing-file"), ("no space left", "no-space"),
                        ("unknown option", "unsupported-option"), ("invalid option", "unsupported-option"),
                        ("device offline", "device-offline"), ("device not found", "device-not-found"),
                        ("error: closed", "transport-closed")):
                    if phrase in text:
                        reason = category
                        break
        self.safe_failure = {"operation": operation, "reason": reason,
                             "exitCode": exit_code if type(exit_code) is int else None}
        super().__init__(message or "Selected physical-device ADB operation failed: " + operation + "/" + reason)


class _StartupCodes:
    def __init__(self):
        self.tail = b""
        self.contexts, self.conditions = set(), set()
        self.lock = threading.Lock()

    def write(self, data):
        from .android_emulator import _classify_startup_error
        with self.lock:
            value = _classify_startup_error(self.tail + data)
            self.contexts.add(value["context"])
            self.conditions.add(value["systemCondition"])
            self.tail = data[-512:]

    def close(self):
        with self.lock:
            self.tail = b""

    def summary(self):
        with self.lock:
            return {"contexts": sorted(self.contexts - {"unknown"}),
                    "systemConditions": sorted(self.conditions - {"unknown"})}


class StartupSummaryCapture(AsyncBinaryCapture):
    """Reuse the existing pipe owner, replacing its file sink with fixed codes."""
    def __init__(self, report_dir):
        self.codes = _StartupCodes()
        super().__init__(report_dir / "unretained-peer-startup", max_segment_bytes=65536, retained_segments=1,
                         sink_factory=lambda *args, **kwargs: self.codes)

    def summary(self):
        return self.codes.summary()

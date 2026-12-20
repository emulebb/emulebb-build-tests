"""Exercise aMule's native View Files action in the monolithic GUI."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

# wxWidgets 3.3.4 wx/defs.h and official aMule 34813928 MenuIDs.h and SearchDlg.cpp.
# Both menu commands and dynamically created search pages share this base.
WX_ID_HIGHEST = 6000
MP_DETAIL = WX_ID_HIGHEST + 2
MP_SHOWLIST = WX_ID_HIGHEST + 5
MP_METINFO = WX_ID_HIGHEST + 42
ID_SEARCHLISTCTRL = WX_ID_HIGHEST + 667


def browse_rust_shares(
    *, process_id: int, peer_name: str, anchor_name: str, file_name: str,
    timeout_seconds: float = 90.0, expected_count: int | None = None,
) -> dict[str, object]:
    """Select a newly browsed file for download in isolated monolithic aMule."""
    if not 0 < timeout_seconds <= 300:
        raise ValueError("Peer browse timeout must be positive and at most 300 seconds")
    arguments = {
        "process_id": process_id, "peer_name": peer_name, "anchor_name": anchor_name,
        "file_name": file_name,
        "timeout_seconds": timeout_seconds,
        "expected_count": expected_count,
    }
    # Bound synchronous Win32 calls even if the GUI stops pumping messages.
    # The worker only attaches to the existing GUI; a timeout kills only the worker.
    child = subprocess.run(
        [sys.executable, "-B", str(Path(__file__).resolve())],
        input=json.dumps(arguments), text=True, capture_output=True, timeout=timeout_seconds + 2,
    )
    if child.returncode:
        raise RuntimeError(child.stderr.strip()[-1200:] or "aMule browse UI worker failed")
    return json.loads(child.stdout)


def _data_view_body(control):
    """Find the row window, excluding header fragments and scroll bars on wxMSW."""
    bounds = control.rectangle()
    candidates = []
    for child in control.children():
        if not child.is_visible():
            continue
        rect = child.rectangle()
        if rect.height() > max(12, bounds.height() // 2) and rect.width() > bounds.width() // 2:
            candidates.append(child)
    if len(candidates) > 1:
        raise RuntimeError("Ambiguous aMule data view body")
    return candidates[0] if candidates else None


def _finished_count(label: str, peer_name: str, expected_count: int | None) -> int | None:
    """Only a finished, unfiltered tab for this peer can establish the baseline."""
    match = re.fullmatch(re.escape(peer_name) + r" \(([1-9][0-9]*)\)", label)
    if not match:
        return None
    count = int(match.group(1))
    if expected_count is not None and count != expected_count:
        raise RuntimeError(f"aMule returned {count} peer files, expected {expected_count}")
    return count


def _read_native_browse(*, process_id, peer_name, anchor_name, file_name, timeout_seconds, expected_count=None):
    """Drive the official Windows GUI from a PID-scoped pywinauto connection."""
    import psutil
    import win32con
    import win32gui
    from pywinauto import Application
    from pywinauto.controls.common_controls import TabControlWrapper
    from pywinauto.win32defines import WM_COMMAND

    if Path(psutil.Process(process_id).exe()).name.lower() != "amule.exe":
        raise ValueError("Peer browse UI requires the isolated monolithic amule.exe PID")
    if not anchor_name or not peer_name or not re.fullmatch(r"[a-zA-Z0-9.]+", file_name):
        raise ValueError("Peer browse requires fixture identities and a plain ASCII canary name")
    app = Application(backend="win32").connect(process=process_id)
    deadline = time.monotonic() + timeout_seconds

    def wait(description, read):
        while time.monotonic() < deadline:
            result = read()
            if result is not None:
                return result
            time.sleep(0.15)
        raise TimeoutError(f"aMule GUI timed out waiting for {description}")

    def unique(windows):
        if len(windows) > 1:
            raise RuntimeError("Ambiguous control in isolated aMule process")
        return windows[0] if windows else None

    def by_id(owner, control_id):
        return unique([w for w in owner.descendants() if w.control_id() == control_id and w.is_visible()])

    main = wait("main window", lambda: unique([
        w for w in app.windows() if w.is_visible() and w.descendants(class_name="ToolbarWindow32")
    ]))

    def switch_page(command):
        for toolbar in main.descendants(class_name="ToolbarWindow32"):
            if toolbar.is_visible():
                for index in range(toolbar.button_count()):
                    if toolbar.get_button_struct(index).idCommand == command:
                        toolbar.button(index).click()
                        return
        raise RuntimeError("aMule toolbar does not expose the requested page")

    def body_by_id(owner, control_id):
        control = by_id(owner, control_id)
        return _data_view_body(control) if control else None

    def row_command(body, command):
        # The popup command belongs to the wx list, while its child renders
        # the rows. Select through the child and post the menu's native command
        # to its owner without taking foreground input from the desktop.
        body.click(coords=(55, 10))
        body.parent().post_message(WM_COMMAND, command)

    def press_button(button):
        button.parent().post_message(WM_COMMAND, button.control_id(), button.handle)

    def check_details(title, field_id, close_id, expected):
        dialog = wait(title, lambda: unique([w for w in app.windows(title=title) if w.is_visible()]))
        try:
            field = wait(title + " identity", lambda: by_id(dialog, field_id))
            if field.window_text() != expected:
                raise RuntimeError(f"aMule {title} does not identify the expected fixture")
        finally:
            close_button = by_id(dialog, close_id)
            if close_button:
                press_button(close_button)
            else:
                dialog.close()
        wait(title + " dismissal", lambda: True if main.is_enabled() else None)

    # IDs are from muuli_wdr.h. wx stores peer/transfer names only in
    # the model; their native Details dialogs surface them as real static text.
    switch_page(10347)  # Searches
    notebook = wait("search notebook", lambda: by_id(main, 10024))
    if any(w.control_id() == ID_SEARCHLISTCTRL for w in notebook.descendants()):
        raise RuntimeError("Isolated aMule already has a search result before View Files")
    switch_page(10348)  # Transfers
    anchor = wait("isolated download anchor list", lambda: body_by_id(main, 10028))
    row_command(anchor, MP_METINFO)
    check_details("File Details", 10033, 5100, anchor_name)
    anchor.click(coords=(25, 8))
    peers = wait("anchor's source list", lambda: body_by_id(main, 10031))
    row_command(peers, MP_DETAIL)
    check_details("Client Details", 10091, 10112, peer_name)
    row_command(peers, MP_SHOWLIST)
    switch_page(10347)  # Searches
    result = wait("new peer browse result list", lambda: body_by_id(notebook, ID_SEARCHLISTCTRL))

    tab = TabControlWrapper(notebook.element_info)

    def tab_label():
        if tab.tab_count() == 1:
            return tab.get_tab_text(0)
        accessible = Application(backend="uia").connect(process=process_id)
        labels = accessible.window(handle=notebook.handle).descendants(control_type="TabItem")
        return labels[0].element_info.name if len(labels) == 1 else ""

    count = wait("finished peer catalog", lambda: _finished_count(tab_label(), peer_name, expected_count))

    # Current browse tabs group results by folder. Type-ahead searches only
    # visible rows. Filter the entire model, then walk its single matching path.
    def set_checked(control_id, checked):
        box = wait(f"filter control {control_id}", lambda: by_id(main, control_id))
        if bool(box.get_check_state()) != checked:
            box.click()
        wait(f"filter state {control_id}", lambda: True if bool(box.get_check_state()) == checked else None)

    set_checked(10005, True)
    set_checked(10016, False)
    set_checked(10017, False)
    field = wait("file filter", lambda: by_id(main, 10014))
    pattern = f"^{re.escape(file_name)}$"
    win32gui.SendMessage(field.handle, win32con.WM_SETTEXT, 0, pattern)
    if field.window_text() != pattern:
        raise RuntimeError("aMule did not accept the exact canary filter")
    if count > 1:
        filtered = f"{peer_name} (1/{count})"
        wait("one matching file in the complete peer catalog", lambda: True if tab_label() == filtered else None)

    # wxDataView Right expands a folder or selects its first child. The
    # generated fixture has at most two parent folders. A folder on its own
    # never enables Download. The caller verifies the resulting .part.met.
    result.click(coords=(70, 10))
    download = wait("native Download button", lambda: by_id(main, 10021))
    for _ in range(6):
        if download.is_enabled():
            break
        result.send_message(win32con.WM_KEYDOWN, win32con.VK_RIGHT, 1)
        result.send_message(win32con.WM_KEYUP, win32con.VK_RIGHT, 1)
    if not download.is_enabled():
        raise RuntimeError("aMule did not select the filtered file in the browse tree")
    press_button(download)
    return {"peerName": peer_name, "anchorName": anchor_name,
            "resultWindow": result.handle, "processId": process_id,
            "resultCount": count}


if __name__ == "__main__":
    try:
        print(json.dumps(_read_native_browse(**json.load(sys.stdin))))
    except Exception as error:
        sys.exit(f"{type(error).__name__}: {error}")

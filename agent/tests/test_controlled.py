"""Launch arguments of the real ``agent.controlled.launch_soffice``.

The process start is faked; what is pinned here is the command line.  Without
``-env:PKG_SharedUnoFile=`` the controlled office boots without the
CipherBoxDataSpace engine and every encrypted save fails with impl_store
Io/Write/16 (live 2026-11-18 for a missing deployment, 2026-11-27 for a
deployment LibreOffice wipes at boot).
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

from agent import controlled
from agent.engine_deploy import UNORC_BOOTSTRAP_NAME, registration_unorc_url


def _launch_arguments(tmp_path: Path) -> list[str]:
    popen = MagicMock(return_value=MagicMock(pid=4242))
    profile = tmp_path / "volume" / ".cipherbox-profile" / "controlled"
    profile.mkdir(parents=True)
    with patch("agent.controlled.find_soffice", return_value=r"C:\lo\soffice.exe"), \
            patch("agent.controlled.subprocess.Popen", popen):
        pid = controlled.launch_soffice(str(tmp_path / "session" / "doc.docx"),
                                        str(profile), "cipherbox-controlled-test",
                                        dict(os.environ))
    assert pid == 4242
    return popen.call_args.args[0]


def test_launch_hands_the_cipherbox_registration_to_the_office(tmp_path: Path):
    args = _launch_arguments(tmp_path)
    profile = tmp_path / "volume" / ".cipherbox-profile" / "controlled"
    assert f"-env:{UNORC_BOOTSTRAP_NAME}={registration_unorc_url(str(profile))}" in args


def test_launch_keeps_the_opener_contract(tmp_path: Path):
    args = _launch_arguments(tmp_path)
    profile = (tmp_path / "volume" / ".cipherbox-profile" / "controlled").as_uri()
    assert args[1] == "-env:UserInstallation=" + profile
    assert "--accept=pipe,name=cipherbox-controlled-test;urp;" in args
    assert "--norestore" in args
    assert not any(arg.endswith(".docx") for arg in args)  # doc is loaded by the link worker
